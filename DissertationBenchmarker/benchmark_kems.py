

import os

from config import (
    ALL_KEMS,
    LIBOQS_KEM_NAMES,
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

"""
KEM / Key Exchange Benchmarks
Covers: ECDH P-256, X25519, RSA-2048, ML-KEM-512/768/1024
"""


# --- Classical KEM wrappers ---
# Each returns a dict of callables: keygen, encaps, decaps
# and a setup() that returns shared state for encaps/decaps


def _setup_ecdh_p256():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def keygen():
        return ec.generate_private_key(ec.SECP256R1())

    priv_a = keygen()
    priv_b = keygen()
    pub_a_bytes = priv_a.public_key().public_bytes(
        encoding=Encoding.X962,
        format=PublicFormat.UncompressedPoint,
    )
    priv_a_bytes = priv_a.private_numbers().private_value.to_bytes(32, "big")

    pub_b = priv_b.public_key()

    # "encaps" = generate ephemeral + derive shared secret
    def encaps():
        eph = ec.generate_private_key(ec.SECP256R1())
        shared = eph.exchange(ec.ECDH(), pub_b)
        return eph, shared

    # "decaps" = derive shared secret from peer's public key
    eph_key, _ = encaps()
    eph_pub = eph_key.public_key()

    def decaps():
        shared = priv_b.exchange(ec.ECDH(), eph_pub)
        return shared

    # Sizes - "ciphertext" for ECDH is the ephemeral public key sent to peer
    eph_pub_bytes = eph_pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    sizes = measure_sizes(pub_a_bytes, priv_a_bytes, eph_pub_bytes, "ciphertext")

    return keygen, encaps, decaps, sizes


def _setup_x25519():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, NoEncryption, PrivateFormat

    def keygen():
        return X25519PrivateKey.generate()

    priv_b = keygen()
    pub_b = priv_b.public_key()

    pub_b_bytes = pub_b.public_bytes(Encoding.Raw, PublicFormat.Raw)
    priv_b_bytes = priv_b.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    def encaps():
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(pub_b)
        return eph, shared

    eph_key, _ = encaps()
    eph_pub = eph_key.public_key()

    def decaps():
        return priv_b.exchange(eph_pub)

    # Sizes - "ciphertext" for X25519 is the ephemeral public key
    eph_pub_bytes = eph_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sizes = measure_sizes(pub_b_bytes, priv_b_bytes, eph_pub_bytes, "ciphertext")
    return keygen, encaps, decaps, sizes


def _setup_rsa_2048_kem():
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

    # "encaps" = encrypt a random 32-byte secret with OAEP
    def encaps():
        secret = os.urandom(32)
        ct = pub.encrypt(
            secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return ct, secret

    ct_sample, _ = encaps()

    def decaps():
        return priv.decrypt(
            ct_sample,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    sizes = measure_sizes(pub_bytes, priv_bytes, ct_sample, "ciphertext")
    return keygen, encaps, decaps, sizes


def _setup_pqc_kem(algo_name):
    import oqs

    liboqs_name = LIBOQS_KEM_NAMES[algo_name]

    def keygen():
        kem = oqs.KeyEncapsulation(liboqs_name)
        pub = kem.generate_keypair()
        return kem, pub

    # Generate a keypair for encaps/decaps
    kem_obj, pub_key = keygen()
    secret_key = kem_obj.export_secret_key()

    def encaps():
        return oqs.KeyEncapsulation(liboqs_name).encap_secret(pub_key)

    ct_sample, ss_sample = encaps()

    def decaps():
        kem_dec = oqs.KeyEncapsulation(liboqs_name, secret_key)
        return kem_dec.decap_secret(ct_sample)

    sizes = measure_sizes(pub_key, secret_key, ct_sample, "ciphertext")
    return lambda: oqs.KeyEncapsulation(liboqs_name).generate_keypair(), encaps, decaps, sizes


# --- Dispatcher ---

SETUP_FUNCS = {
    "ECDH-P256": _setup_ecdh_p256,
    "X25519": _setup_x25519,
    "RSA-2048": _setup_rsa_2048_kem,
}


def benchmark_kem(algo_name):
    platform_name = get_platform_name()
    iters = get_iterations(algo_name)
    algo_type = "classical" if algo_name in ("ECDH-P256", "X25519", "RSA-2048") else "pqc"

    print(f"\n{'='*60}")
    print(f"  KEM: {algo_name} ({iters} iterations)")
    print(f"{'='*60}")

    if algo_name in SETUP_FUNCS:
        keygen, encaps, decaps, sizes = SETUP_FUNCS[algo_name]()
    else:
        keygen, encaps, decaps, sizes = _setup_pqc_kem(algo_name)

    results = []
    base = {
        "platform": platform_name,
        "algorithm": algo_name,
        "type": algo_type,
        "public_key_bytes": sizes.get("public_key_bytes", ""),
        "private_key_bytes": sizes.get("private_key_bytes", ""),
        "ciphertext_bytes": sizes.get("ciphertext_bytes", ""),
        "signature_bytes": "",
    }

    # Key generation
    print("  Benchmarking keygen...")
    timing = time_operation(keygen, iters)
    mem = measure_memory(keygen)
    results.append({**base, "operation": "keygen", **timing, "peak_memory_kb": mem})

    # Encapsulation
    print("  Benchmarking encaps...")
    timing = time_operation(lambda: encaps(), iters)
    mem = measure_memory(lambda: encaps())
    results.append({**base, "operation": "encaps", **timing, "peak_memory_kb": mem})

    # Decapsulation
    print("  Benchmarking decaps...")
    timing = time_operation(decaps, iters)
    mem = measure_memory(decaps)
    results.append({**base, "operation": "decaps", **timing, "peak_memory_kb": mem})

    return results


def benchmark_all_kems():
    platform_name = get_platform_name()
    all_results = []

    print(f"\n{'#'*60}")
    print(f"  KEM Benchmarks - Platform: {platform_name}")
    print(f"{'#'*60}")

    for algo in ALL_KEMS:
        try:
            results = benchmark_kem(algo)
            all_results.extend(results)
        except Exception as e:
            print(f"  ERROR benchmarking {algo}: {e}")
        wait_for_cooldown()

    save_results(all_results, platform_name)
    return all_results


if __name__ == "__main__":
    benchmark_all_kems()
