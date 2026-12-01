import threading
import logging
from typing import Callable , Optional
from client.protocol.messages import(MessageType,
    OperationCode,
    KeyExchangeAlgorithm,
    ProtocolCodec,
    ProtocolSession,
    ProtocolError,)

from client.transport.tcp import TCPTransport,TransportError


logger =  logging.getLogger("service.messenger")

class MessengerService:
    #İstemci uygulama (Service) katmanı.Sunucuya bağlanır, el sıkışmayı yapar, arka planda dinleme döngüsü başlatır ve mesajları iletir.
    def __init__(self,
        client_name: str,
        on_text_received: Optional[Callable[[str], None]] = None,
        on_status_change: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        ):

        self.client_name = client_name
        self.on_text_received = on_text_received or (lambda msg: print(f"\n[GELEN MESAJ]: {msg}"))
        self.on_status_change = on_status_change or (lambda st: logger.info("DURUM: %s", st))
        self.on_error = on_error or (lambda err: logger.error("HATA: %s", err))

        self._transport: Optional[TCPTransport] = None
        self._session: Optional[ProtocolSession] = None
        self._recv_thread: Optional[threading.Thread] = None
        self._running = False
        self.mode = OperationCode.INSECURE

    def connect(self,
        host: str,
        port: int,
        mode: OperationCode = OperationCode.INSECURE,
        kx_alg: KeyExchangeAlgorithm = KeyExchangeAlgorithm.NONE,
    ) -> None:
            #Sunucuya bağlanır, el sıkışmayı yapar ve arka planda dinleme döngüsünü başlatır.
        self.mode = mode
        self._transport = TCPTransport.connect(host, port)
        self._session = ProtocolSession(self._transport, self.client_name, mode, kx_alg)

        hello_payload = ProtocolCodec.encode_hello(mode, kx_alg, self.client_name)
        self._session.send_message(MessageType.HELLO, hello_payload)

        msg_type, ack_payload = self._session.receive_message()
        if msg_type == MessageType.ERROR:
            err = ProtocolCodec.decode_error(ack_payload)
            raise ProtocolError(f"Sunucu bağlantiyi reddetti [{err.error_code.name}]: {err.message}")

        if msg_type != MessageType.ACK:
            raise ProtocolError(f"Beklenmeyen el sikisma yaniti: {msg_type}")

        self.on_status_change(f"Sunucuya bağlanildi ({host}:{port}) - Mod: {mode.name}")
       
        # 3. Arka plan alıcı döngüsünü başlat
        self._running = True
        self._recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self._recv_thread.start()

    def send_text(self, text: str) -> int:
            #Kullanıcıdan alınan metin mesajını sunucuya gönderir.
            if not self._session or not self._running:
                raise RuntimeError("Sunucuya aktif bir bağlanti yok.")

            payload = ProtocolCodec.encode_text(text)
            sent_bytes = self._session.send_message(MessageType.TEXT, payload)
            logger.info("TEXT gönderildi | %d byte | şifreli=False", sent_bytes)
            return sent_bytes

    def _receive_loop(self) -> None:
        #Sunucudan gelen mesajları sürekli dinleyen arka plan iş parçacığı.
            assert self._session is not None
            while self._running:
                try:
                        msg_type, payload = self._session.receive_message()

                        if msg_type == MessageType.TEXT:
                            text = ProtocolCodec.decode_text(payload)
                            logger.info("TEXT alındı | %d byte | şifreli=False", len(payload))
                            self.on_text_received(text)

                        elif msg_type == MessageType.ERROR:
                            err = ProtocolCodec.decode_error(payload)
                            self.on_error(f"[{err.error_code.name}] {err.message}")

                        elif msg_type == MessageType.ACK:
                            logger.debug("ACK alindi: %s", payload)

                        else:
                            logger.warning("Henüz desteklenmeyen mesaj tipi: %s", msg_type)

                except (TransportError, ProtocolError) as exc:
                        if self._running:
                            self._running = False
                            self.on_error(f"Bağlanti kesildi: {exc}")
                break

    def disconnect(self) -> None:
        #Sunucu ile olan baglantıyı keser
            self._running = False
            if self._transport:
                self._transport.close()
                self._transport = None
                self._session = None
            self.on_status_change("Bağlanti kapatildi.")


 