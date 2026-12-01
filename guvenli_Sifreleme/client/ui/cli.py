from client.protocol.messages import OperationMode, KeyExchangeAlgorithm
from client.services.messenger import MessengerService


def run_cli() -> None:
    print("=== GÜVENLİ HABERLEŞME İSTEMCİSİ ===")
    host = input("Sunucu IP adresi (varsayilan 127.0.0.1): ").strip() or "127.0.0.1"
    port_str = input("Sunucu Portu (varsayilan 5000): ").strip() or "5000"
    client_name = input("İstemci adiniz (ör. Ali): ").strip() or "Client-A"

    print("\nÇalışma Modu Seçin:")
    print("  1 - Güvensiz Mod (Düz Metin / Şifresiz)")
    print("  2 - Güvenli Mod (AES-128 Şifreli)")
    mode_choice = input("Seçiminiz (1/2): ").strip()

    if mode_choice == "2":
        mode = OperationMode.SECURE
        print("\nAnahtar Dagitim Yöntemi Seçin:")
        print("  1 - RSA-2048")
        print("  2 - Diffie-Hellman (2048-bit)")
        print("  3 - ECDH (P-256)")
        print("  4 - Kyber (ML-KEM-768)")
        kx_map = {
            "1": KeyExchangeAlgorithm.RSA_2048,
            "2": KeyExchangeAlgorithm.DH_2048,
            "3": KeyExchangeAlgorithm.ECDH_P256,
            "4": KeyExchangeAlgorithm.KYBER_768,
        }
        kx_alg = kx_map.get(input("Seçiminiz (1-4): ").strip(), KeyExchangeAlgorithm.RSA_2048)
    else:
        mode = OperationMode.INSECURE
        kx_alg = KeyExchangeAlgorithm.NONE

    service = MessengerService(client_name=client_name)
    service.connect(host, int(port_str), mode=mode, kx_alg=kx_alg)

    try:
        while True:
            print("\n--- İŞLEM MENÜSÜ ---")
            print("  1 - Metin Mesaji Gönder")
            print("  2 - PDF Dosyasi Gönder")
            print("  0 - Cikis")
            action = input("Secim: ").strip()

            if action == "1":
                text = input("Gönderilecek metin: ")
                service.send_text(text)
            elif action == "2":
                pdf_path = input("PDF dosya yolu (sürükleyip birakabilirsiniz): ").strip().strip('"')
                service.send_file(pdf_path)
            elif action == "0":
                break
    finally:
        service.disconnect()