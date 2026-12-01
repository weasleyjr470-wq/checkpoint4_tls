import socket, ssl

def sambung(host, verifikasi=True):
    ctx = ssl.create_default_context()
    if not verifikasi:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                print(f"[DITERIMA] {host} (verifikasi={'ON' if verifikasi else 'OFF'})")
                print("  Versi TLS  :", s.version())
                print("  Cipher     :", s.cipher())
                if verifikasi:
                    c = s.getpeercert()
                    print("  Nama       :", c.get("subjectAltName", ())[:2])
                    print("  Penerbit   :", dict(x[0] for x in c["issuer"]).get("organizationName"))
                    print("  Berlaku s/d:", c["notAfter"])
    except ssl.SSLCertVerificationError as e:
        print(f"[DITOLAK]  {host}")
        print("  Alasan     :", e.verify_message)
    except Exception as e:
        print(f"[ERROR]    {host} -> {type(e).__name__}: {e}")

print("=== BAGIAN A: situs normal ===")
for h in ["www.wikipedia.org", "www.google.com", "github.com", "example.com"]:
    sambung(h)

print("\n=== BAGIAN B: sertifikat bermasalah (verifikasi ON) ===")
for h in ["expired.badssl.com", "wrong.host.badssl.com",
          "self-signed.badssl.com", "untrusted-root.badssl.com"]:
    sambung(h)

print("\n=== BAGIAN C: verifikasi DIMATIKAN (hanya percobaan) ===")
for h in ["expired.badssl.com", "self-signed.badssl.com"]:
    sambung(h, verifikasi=False)