from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


output_dir = Path("/app/test_certs")
output_dir.mkdir(parents=True, exist_ok=True)

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

now = datetime.now(timezone.utc)

subject = issuer = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IR"),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "SHADOWSCAN Local Test",
        ),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ]
)

certificate = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(days=1))
    .not_valid_after(now + timedelta(days=30))
    .add_extension(
        x509.SubjectAlternativeName(
            [x509.DNSName("localhost")]
        ),
        critical=False,
    )
    .add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    )
    .sign(private_key, hashes.SHA256())
)

key_path = output_dir / "tls-target.key"
cert_path = output_dir / "tls-target.crt"

key_path.write_bytes(
    private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
)

cert_path.write_bytes(
    certificate.public_bytes(serialization.Encoding.PEM)
)

print("Certificate:", cert_path)
print("Private key:", key_path)
print("SAN: DNS:localhost")
print(
    "Valid until:",
    certificate.not_valid_after_utc.isoformat(),
)