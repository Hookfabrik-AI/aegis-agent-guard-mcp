"""OpenSSL Ed25519 wrapper; no homegrown cryptography or on-disk private keys."""
import ctypes
from pathlib import Path
LIB=ctypes.CDLL(str(Path(__file__).parent/'native/libp4_signing.so'))
LIB.p4_keygen.restype=ctypes.c_void_p
LIB.p4_key_from_seed.argtypes=[ctypes.c_char_p]; LIB.p4_key_from_seed.restype=ctypes.c_void_p
LIB.p4_keyfree.argtypes=[ctypes.c_void_p]
LIB.p4_public.argtypes=[ctypes.c_void_p,ctypes.c_void_p]; LIB.p4_public.restype=ctypes.c_int
LIB.p4_sign.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_size_t,ctypes.c_void_p]; LIB.p4_sign.restype=ctypes.c_int
LIB.p4_verify.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_size_t,ctypes.c_char_p]; LIB.p4_verify.restype=ctypes.c_int
LIB.p4_harden.restype=ctypes.c_int
class Key:
    def __init__(self,seed=None):
        if seed is not None and len(seed)!=32: raise ValueError('seed length')
        self.handle=LIB.p4_key_from_seed(seed) if seed is not None else LIB.p4_keygen()
        if not self.handle: raise RuntimeError('Ed25519 unavailable')
        data=ctypes.create_string_buffer(32)
        if not LIB.p4_public(self.handle,data): raise RuntimeError('public key')
        self.public=data.raw
    def sign(self,message):
        data=ctypes.create_string_buffer(64)
        if not self.handle or not LIB.p4_sign(self.handle,message,len(message),data): raise RuntimeError('sign failed')
        return data.raw
    def close(self):
        if self.handle: LIB.p4_keyfree(self.handle); self.handle=None

def verify(public,message,signature):
    return len(public)==32 and len(signature)==64 and LIB.p4_verify(public,message,len(message),signature)==1

def harden():
    if LIB.p4_harden()!=1: raise RuntimeError('witness hardening failed')
