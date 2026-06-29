"""Sample Python file with classical crypto imports."""

import cryptography.hazmat.primitives.asymmetric.rsa
import cryptography.hazmat.primitives.asymmetric.ec
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives import hashes


def generate_rsa_key():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key


def generate_ec_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key


def generate_rsa_key_pycryptodome():
    key = RSA.generate(2048)
    return key
