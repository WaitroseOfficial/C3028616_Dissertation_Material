"""
Digital Signature Benchmarks
Covers: ECDSA P-256, Ed25519, RSA-2048, ML-DSA-44/65/87, SLH-DSA-SHAKE-128s
"""

from config import (
    ALL_SIGS,
    LIBOQS_SIG_NAMES,
    SIGN_MESSAGE,
    get_iterations,
    get_platform_name,
)
from utils import (
    measure_memory,
    measure_sizes,
    save_results,
    time_operation,
    wait_for_cooldown,
)


# --- Classical signature wrappers ---


def _setup_ecdsa_p256():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization

    def keygen():
        return ec.generate_private_key(ec.SECP256R1())

    priv = keygen()
    pub = priv.public_key()

    pub_bytes = pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    priv_bytes = priv.private_numbers().private_value.to_bytes(32, "big")

    sig_sample = priv.sign(SIGN_MESSAGE, ec.ECDSA(hashes.SHA256()))

    def sign():
        return priv.sign(SIGN_MESSAGE, ec.ECDSA(hashes.SHA256()))

    def verify():
        pub.verify(sig_sample, SIGN_MESSAGE, ec.ECDSA(hashes.SHA256()))

    sizes = measure_sizes(pub_bytes, priv_bytes, sig_sample, "signature")
    return keygen, sign, verify, sizes


def _setup_ed25519():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

    def keygen():
        return Ed25519PrivateKey.generate()

    priv = keygen()
    pub = priv.public_key()

    pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    sig_sample = priv.sign(SIGN_MESSAGE)

    def sign():
        return priv.sign(SIGN_MESSAGE)

    def verify():
        pub.verify(sig_sample, SIGN_MESSAGE)

    sizes = measure_sizes(pub_bytes, priv_bytes, sig_sample, "signature")
    return keygen, sign, verify, sizes


def _setup_rsa_2048_sig():
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization

    def keygen():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    priv = keygen()
    pub = priv.public_key()

    pub_bytes = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_bytes = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    sig_sample = priv.sign(
        SIGN_MESSAGE,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    def sign():
        return priv.sign(
            SIGN_MESSAGE,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

    def verify():
        pub.verify(
            sig_sample,
            SIGN_MESSAGE,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

    sizes = measure_sizes(pub_bytes, priv_bytes, sig_sample, "signature")
    return keygen, sign, verify, sizes


def _setup_pqc_sig(algo_name):
    import oqs

    liboqs_name = LIBOQS_SIG_NAMES[algo_name]

    def keygen():
        sig = oqs.Signature(liboqs_name)
        pub = sig.generate_keypair()
        return sig, pub

    sig_obj, pub_key = keygen()
    secret_key = sig_obj.export_secret_key()

    sig_sample = sig_obj.sign(SIGN_MESSAGE)

    def sign():
        s = oqs.Signature(liboqs_name, secret_key)
        return s.sign(SIGN_MESSAGE)

    def verify():
        v = oqs.Signature(liboqs_name)
        return v.verify(SIGN_MESSAGE, sig_sample, pub_key)

    sizes = measure_sizes(pub_key, secret_key, sig_sample, "signature")
    return lambda: oqs.Signature(liboqs_name).generate_keypair(), sign, verify, sizes


# --- Dispatcher ---

SETUP_FUNCS = {
    "ECDSA-P256": _setup_ecdsa_p256,
    "Ed25519": _setup_ed25519,
    "RSA-2048": _setup_rsa_2048_sig,
}


def benchmark_sig(algo_name):
    platform_name = get_platform_name()
    iters = get_iterations(algo_name)
    algo_type = "classical" if algo_name in ("ECDSA-P256", "Ed25519", "RSA-2048") else "pqc"

    print(f"\n{'='*60}")
    print(f"  SIG: {algo_name} ({iters} iterations)")
    print(f"{'='*60}")

    if algo_name in SETUP_FUNCS:
        keygen, sign, verify, sizes = SETUP_FUNCS[algo_name]()
    else:
        keygen, sign, verify, sizes = _setup_pqc_sig(algo_name)

    results = []
    base = {
        "platform": platform_name,
        "algorithm": algo_name,
        "type": algo_type,
        "public_key_bytes": sizes.get("public_key_bytes", ""),
        "private_key_bytes": sizes.get("private_key_bytes", ""),
        "ciphertext_bytes": "",
        "signature_bytes": sizes.get("signature_bytes", ""),
    }

    # Key generation
    print("  Benchmarking keygen...")
    timing = time_operation(keygen, iters)
    mem = measure_memory(keygen)
    results.append({**base, "operation": "keygen", **timing, "peak_memory_kb": mem})

    # Signing
    print("  Benchmarking sign...")
    timing = time_operation(sign, iters)
    mem = measure_memory(sign)
    results.append({**base, "operation": "sign", **timing, "peak_memory_kb": mem})

    # Verification
    print("  Benchmarking verify...")
    timing = time_operation(verify, iters)
    mem = measure_memory(verify)
    results.append({**base, "operation": "verify", **timing, "peak_memory_kb": mem})

    return results


def benchmark_all_sigs():
    platform_name = get_platform_name()
    all_results = []

    print(f"\n{'#'*60}")
    print(f"  Signature Benchmarks - Platform: {platform_name}")
    print(f"{'#'*60}")

    for algo in ALL_SIGS:
        try:
            results = benchmark_sig(algo)
            all_results.extend(results)
        except Exception as e:
            print(f"  ERROR benchmarking {algo}: {e}")
        wait_for_cooldown()

    save_results(all_results, platform_name)
    return all_results


if __name__ == "__main__":
    benchmark_all_sigs()
