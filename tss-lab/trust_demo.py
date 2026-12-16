#!/usr/bin/env python3
"""Educational trust-chain demo; does not modify or emulate iPhone trust."""
from __future__ import annotations
import hashlib
import hmac

def sign_for_demo(private_demo_key: bytes, message: bytes) -> str:
    # HMAC is used only to demonstrate integrity/authentication concepts.
    # It is NOT Apple's signature algorithm or a substitute for Image4/APTickets.
    return hmac.new(private_demo_key, message, hashlib.sha256).hexdigest()

def verify_for_demo(public_demo_key: bytes, message: bytes, signature: str) -> bool:
    # In this toy model both sides share a key. Real public-key trust chains differ.
    expected = sign_for_demo(public_demo_key, message)
    return hmac.compare_digest(expected, signature)

def main():
    demo_key = b"local-lab-demo-key-do-not-use-for-security"
    firmware = b"example firmware manifest: iPhone14,4 / hypothetical build"
    signature = sign_for_demo(demo_key, firmware)
    print("A15 trust-chain teaching demo")
    print("Toy signature:", signature)
    print("Trusted demo key accepts:", verify_for_demo(demo_key, firmware, signature))
    print("Different key accepts:", verify_for_demo(b"not-the-demo-key", firmware, signature))
    print("\nThis only demonstrates a toy verifier. It does not change iPhone trust,")
    print("does not create Apple signatures, and cannot authorize an IPSW restore.")

if __name__ == "__main__":
    main()
