import asyncio
import uuid
import hmac
import hashlib
import pickle
from typing import Any, Dict, Optional, Callable, Awaitable
from abc import ABC, abstractmethod
from datetime import datetime

class ProtocolError(Exception):
    pass

class Packet:
    __slots__ = ("id", "payload", "timestamp", "signature")

    def __init__(self, payload: Any, signature: str):
        self.id = uuid.uuid4().hex
        self.payload = payload
        self.timestamp = datetime.utcnow().isoformat()
        self.signature = signature

class StreamAuthenticator:
    def __init__(self, secret: str):
        self._key = secret.encode()

    def sign(self, data: bytes) -> str:
        return hmac.new(self._key, data, hashlib.sha384).hexdigest()

    def verify(self, data: bytes, signature: str) -> bool:
        expected = self.sign(data)
        return hmac.compare_digest(expected, signature)

class BaseMiddleware(ABC):
    @abstractmethod
    async def __call__(self, packet: Packet, next_call: Callable[[Packet], Awaitable[None]]) -> None:
        ...

class VortexNode:
    def __init__(self, host: str, port: int, secret: str):
        self.host = host
        self.port = port
        self.auth = StreamAuthenticator(secret)
        self.middleware_stack: list[BaseMiddleware] = []
        self._active = False

    def use(self, middleware: BaseMiddleware) -> None:
        self.middleware_stack.append(middleware)

    async def _execute_pipeline(self, packet: Packet, final_handler: Callable[[Packet], Awaitable[None]]) -> None:
        async def _run(idx: int, p: Packet):
            if idx < len(self.middleware_stack):
                await self.middleware_stack[idx](p, lambda p_next: _run(idx + 1, p_next))
            else:
                await final_handler(p)
        await _run(0, packet)

    async def _process_stream(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        addr = writer.get_extra_info('peername')
        
        try:
            while self._active:
                header = await reader.read(64)
                if not header:
                    break
                
                signature = header.decode().strip()
                payload_size_data = await reader.read(8)
                payload_size = int.from_bytes(payload_size_data, 'big')
                
                raw_payload = await reader.readexactly(payload_size)
                
                if not self.auth.verify(raw_payload, signature):
                    raise ProtocolError(f"Integrity check failed for {addr}")

                payload = pickle.loads(raw_payload)
                packet = Packet(payload, signature)

                await self._execute_pipeline(packet, self.on_message)
                
        except Exception as e:
            print(f"Runtime error at {addr}: {e}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def on_message(self, packet: Packet):
        # Default handler for inheritance
        pass

    async def serve(self):
        self._active = True
        server = await asyncio.start_server(self._process_stream, self.host, self.port)
        async with server:
            await server.serve_forever()

class DistributedWorker(VortexNode):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.results: asyncio.Queue[Packet] = asyncio.Queue()

    async def on_message(self, packet: Packet):
        print(f"Processing event {packet.id} arrived at {packet.timestamp}")
        await self.results.put(packet)

    async def emit(self, data: Any):
        raw_data = pickle.dumps(data)
        signature = self.auth.sign(raw_data)
        
        _, writer = await asyncio.open_connection(self.host, self.port)
        
        header = signature.ljust(64).encode()
        size = len(raw_data).to_bytes(8, 'big')
        
        writer.write(header + size + raw_data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
                                
