import typing
from ...definitions import *
from ...archs.asm_utils import *

if typing.TYPE_CHECKING:
    from concrete_device import ConcreteDevice

class BaseArch_debugger():
    def __init__(self, vector_table_addr, debugger_addr, storage_addr, transmission_size=DEBUGGER_BLOCKSIZE_TRANSMISSION) -> None:
        self.vector_table_addr = vector_table_addr
        self.debugger_addr = debugger_addr
        self.storage_addr = storage_addr
        self.transmission_size=transmission_size
        self.ok_read_size = 2  # length of the "OK" after each POKE block
        self.sc = ShellcodeCrafter(None, None)

    def create_debugger_vbar(self) -> bytes:
        raise NotImplementedError()

    def read_vbar(self):
        raise NotImplementedError()

    def write_vbar(self, address):
        raise NotImplementedError()

    def disable_mmu(self):
        '''
        Disable the MMU on the target device.
        '''
        raise NotImplementedError()

    def read_mmu(self):
        '''
        Read sctlr_el3 from the device
        '''
        raise NotImplementedError()

    def enable_mmu(self):
        '''
        Enable the MMU on the target device
        '''
        raise NotImplementedError()

    def write(self, data):
        raise NotImplementedError()

    def read(self, len):
        raise NotImplementedError()

    def get_stub_location(self):
        raise NotImplementedError()

    def ks_to_bytes(self, ks_code):
        return b"".join([int.to_bytes(x, 1, "little") for x in ks_code[0]])

    def _memdump_region_impl(self, mem_param: bytes, size: int) -> bytes:
        """Shared implementation for PEEK-based memory reads."""
        self.write(b"PEEK")
        self.write(mem_param)

        received = b""
        while len(received) < size:
            remaining = size - len(received)
            blk_sz = self.transmission_size if remaining >= self.transmission_size else remaining
            # A read can be short: ACK only once the block is complete.
            block = b""
            while len(block) < blk_sz:
                block += self.read(blk_sz - len(block))
            self.write(b"ACK\x00")
            received += block

        # After an exact multiple of the block size, the device sends one empty block.
        if size > 0 and size % self.transmission_size == 0:
            try:
                self.read(self.transmission_size)
            except Exception:
                pass  # a timeout is normal here
            self.write(b"ACK\x00")

        return received

    def _memwrite_region_impl(self, mem_param: bytes, data: bytes) -> None:
        """Shared implementation for POKE-based memory writes."""
        self.write(b"POKE")
        self.write(mem_param)

        payload = data
        while len(payload) > 0:
            remaining = self.transmission_size
            if len(payload) < self.transmission_size:
                remaining = len(payload)

            send = payload[:remaining]
            payload = payload[remaining:]

            self.write(send)
            message = self.read(self.ok_read_size)
            if not message.startswith(b"OK"):
                raise RuntimeError(f"Error writing data to device: expected OK, got {message!r}")
            self.write(b"ACK\x00")

