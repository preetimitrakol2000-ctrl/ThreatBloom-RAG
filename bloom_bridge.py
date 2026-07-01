import ctypes
import os
import sys

class BloomBridge:
    def __init__(self):
        if not os.path.exists("./libbloom.so") and not os.path.exists("./libbloom.dll"):
            if sys.platform.startswith("win"):
                os.system("gcc -shared -o libbloom.dll bloom_filter.c")
                lib_path = "./libbloom.dll"
            else:
                os.system("gcc -shared -fPIC -o libbloom.so bloom_filter.c")
                lib_path = "./libbloom.so"
        else:
            lib_path = "./libbloom.dll" if sys.platform.startswith("win") else "./libbloom.so"

        self.lib = ctypes.CDLL(lib_path)
        self.lib.init_bloom.restype = ctypes.c_void_p
        self.lib.register_threat_signature.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self.lib.assess_threat_presence.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self.lib.assess_threat_presence.restype = ctypes.c_bool
        self.lib.destroy_bloom.argtypes = [ctypes.c_void_p]
        
        self.bloom_ptr = self.lib.init_bloom()

    def add_signature(self, txt: str):
        self.lib.register_threat_signature(self.bloom_ptr, txt.encode('utf-8'))

    def check_presence(self, txt: str) -> bool:
        return self.lib.assess_threat_presence(self.bloom_ptr, txt.encode('utf-8'))

    def __del__(self):
        if hasattr(self, 'lib') and self.bloom_ptr:
            self.lib.destroy_bloom(self.bloom_ptr)
