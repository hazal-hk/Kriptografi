import os
import hashlib
import threading
import logging
from pathlib import Path
from typing import Callable, Optional
from client.protocol.messages import (
    MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
    ProtocolCodec,
    ProtocolSession,
    ProtocolError,
)
from client.transport.tcp import TCPTransport, TransportError
from client.security.aes_lib import AES128Lib, AESCipherError

logger = logging.getLogger("service.messenger")
CHUNK_SIZE = 4096  # 4 KB
# Adım 5'te dinamik anahtar dağıtımı eklenene kadar geçici 16 byte test anahtarı
TEMP_TEST_KEY = b"KTU_KRIPTO_128!!"


class MessengerService:
    """
    İstemci uygulama (Service) katmani.
    Güvensiz modda düz veri, Güvenli modda AES-128-CBC şifreli veri gönderip alir.
    """

    def __init__(
        self,
        client_name: str,
        download_dir: str = "received_files",
        on_text_received: Optional[Callable[[str], None]] = None,
        on_file_received: Optional[Callable[[str, int], None]] = None,
        on_status_change: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ):
        self.client_name = client_name
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(parents=True, exist_ok=True)

        self.on_text_received = on_text_received or (lambda msg: print(f"\n[GELEN MESAJ]: {msg}"))
        self.on_file_received = on_file_received or (
            lambda path, size: print(f"\n[DOSYA KAYDEDİLDİ]: {path} ({size} byte)")
        )
        self.on_status_change = on_status_change or (lambda st: logger.info("DURUM: %s", st))
        self.on_error = on_error or (lambda err: logger.error("HATA: %s", err))

        self._transport: Optional[TCPTransport] = None
        self._session: Optional[ProtocolSession] = None
        self._recv_thread: Optional[threading.Thread] = None
        self._running = False
        self.mode = OperationCode.INSECURE
        self._cipher: Optional[AES128Lib] = None

        # Gelen dosya birleştirme tamponu
        self._incoming_file_name: Optional[str] = None
        self._incoming_file_size: int = 0
        self._incoming_chunks: list[bytes] = []

    def set_aes_key(self, key: bytes) -> None:
        """Paylasilan 16 byte AES anahtarini aktif eder."""
        self._cipher = AES128Lib(key)

    def _pack_app_payload(self, plain_payload: bytes) -> bytes:
        """Güvenli modda payload'u AES-128-CBC ile sifreler, güvensiz modda düz birakir."""
        if self.mode == OperationCode.SECURE:
            if not self._cipher:
                raise RuntimeError("Güvenli mod aktif ancak AES anahtari tanimlanmamis!")
            return self._cipher.encrypt(plain_payload)
        return plain_payload

    def _unpack_app_payload(self, raw_payload: bytes) -> bytes:
        """Güvenli modda gelen payload'u AES-128-CBC ile çözer, güvensiz modda düz döner."""
        if self.mode == OperationCode.SECURE:
            if not self._cipher:
                raise RuntimeError("Güvenli mod aktif ancak AES anahtari tanimlanmamis!")
            return self._cipher.decrypt(raw_payload)
        return raw_payload

    def connect(
        self,
        host: str,
        port: int,
        mode: OperationCode = OperationCode.INSECURE,
        kx_alg: KeyExchangeAlgorithm = KeyExchangeAlgorithm.NONE,
    ) -> None:
        self.mode = mode
        self._transport = TCPTransport.connect(host, port)
        self._session = ProtocolSession(self._transport)

        hello_payload = ProtocolCodec.encode_hello(mode, kx_alg, self.client_name)
        self._session.send_message(MessageType.HELLO, hello_payload)

        msg_type, ack_payload = self._session.receive_message()
        if msg_type == MessageType.ERROR:
            err = ProtocolCodec.decode_error(ack_payload)
            raise ProtocolError(f"Sunucu reddetti [{err.error_code.name}]: {err.message}")
        if msg_type != MessageType.ACK:
            raise ProtocolError(f"Beklenmeyen el sikisma yaniti: {msg_type}")

        # Adım 5'te KeyExchange stratejileri eklenene kadar geçici test anahtarı
        if self.mode == OperationCode.SECURE:
            self.set_aes_key(TEMP_TEST_KEY)

        self.on_status_change(f"Bağlanildi ({host}:{port}) | Mod: {mode.name}")

        self._running = True
        self._recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self._recv_thread.start()

    def send_text(self, text: str) -> int:
        if not self._session or not self._running:
            raise RuntimeError("Sunucuya aktif bir bağlantı yok.")
        plain = ProtocolCodec.encode_text(text)
        payload = self._pack_app_payload(plain)
        sent = self._session.send_message(MessageType.TEXT, payload)
        logger.info("TEXT gönderildi | %d byte | sifreli=%s", sent, self.mode == OperationCode.SECURE)
        return sent

    def send_file(self, file_path: str) -> None:
        # Seçilen PDF dosyasini 4 KB (4096 byte) parçalara bölerek gönderir.
        if not self._session or not self._running:
            raise RuntimeError("Sunucuya aktif bir bağlanti yok.")

        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Dosya bulunamadi: {file_path}")

        file_size = path.stat().st_size
        sha256 = hashlib.sha256()

        # 1. FILE_START
        start_plain = ProtocolCodec.encode_file_start(file_size, path.name)
        self._session.send_message(MessageType.FILE_START, self._pack_app_payload(start_plain))

        # 2. 4 KB FILE_CHUNK paketleri
        seq_num = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha256.update(chunk)
                chunk_plain = ProtocolCodec.encode_file_chunk(seq_num, chunk)
                self._session.send_message(MessageType.FILE_CHUNK, self._pack_app_payload(chunk_plain))
                seq_num += 1

        # 3. FILE_END (SHA-256 özeti)
        end_plain = ProtocolCodec.encode_file_end(sha256.digest())
        self._session.send_message(MessageType.FILE_END, self._pack_app_payload(end_plain))
        self.on_status_change(
            f"Dosya gönderildi: {path.name} ({seq_num} parca, {file_size} byte, sifreli={self.mode == OperationCode.SECURE})"
        )

    def _receive_loop(self) -> None:
        assert self._session is not None
        while self._running:
            try:
                msg_type, raw_payload = self._session.receive_message()

                if msg_type == MessageType.ERROR:
                    err = ProtocolCodec.decode_error(raw_payload)
                    self.on_error(f"[{err.error_code.name}] {err.message}")
                    continue

                # Güvenli moddaysa gelen paketi çöz
                payload = self._unpack_app_payload(raw_payload)

                if msg_type == MessageType.TEXT:
                    text = ProtocolCodec.decode_text(payload)
                    self.on_text_received(text)

                elif msg_type == MessageType.FILE_START:
                    meta = ProtocolCodec.decode_file_start(payload)
                    self._incoming_file_name = os.path.basename(meta.file_name)
                    self._incoming_file_size = meta.file_size
                    self._incoming_chunks = []
                    self.on_status_change(
                        f"Dosya aliniyor: {self._incoming_file_name} ({meta.file_size} byte)"
                    )

                elif msg_type == MessageType.FILE_CHUNK:
                    chunk = ProtocolCodec.decode_file_chunk(payload)
                    self._incoming_chunks.append(chunk.data)

                elif msg_type == MessageType.FILE_END:
                    expected_hash = ProtocolCodec.decode_file_end(payload)
                    full_data = b"".join(self._incoming_chunks)
                    actual_hash = hashlib.sha256(full_data).digest()

                    if actual_hash != expected_hash:
                        self.on_error("Dosya bozuk! SHA-256 özeti uyusmuyor.")
                    elif self._incoming_file_name:
                        out_path = self.download_dir / self._incoming_file_name
                        with open(out_path, "wb") as f:
                            f.write(full_data)
                        self.on_file_received(str(out_path), len(full_data))

                    self._incoming_file_name = None
                    self._incoming_chunks = []

            except (TransportError, ProtocolError, AESCipherError) as exc:
                if self._running:
                    self._running = False
                    self.on_error(f"Iletisim/Sifreleme hatasi: {exc}")
                break

    def disconnect(self) -> None:
        self._running = False
        if self._transport:
            self._transport.close()
            self._transport = None
            self._session = None