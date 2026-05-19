"""
HSMS (High-Speed SECS Message Services) Protocol Implementation
================================================================

Implements HSMS protocol (SEMI E37) for SECS/GEM communication.

Fixes included:
- Passive mode MUST NOT send Select.req; it waits for peer Select.req and replies Select.rsp
- Prevent pending-reply collisions by matching expected HSMS message types
- Randomize system-bytes start to reduce collisions across peers
"""

import asyncio
import inspect
import struct
import logging
import secrets
from enum import IntEnum
from typing import Optional, Tuple, Callable, Dict, Any, Set
from dataclasses import dataclass
from .secs2 import decode, format_bytes

logger = logging.getLogger(__name__)



def _safe_decode_secs2(payload: bytes):
    try:
        obj, used = decode(payload)
        return True, obj
    except Exception as e:
        return False, str(e)


def _pretty_secs(obj, indent=0):
    """Pretty print SECS-II decoded data"""
    spacing = "  " * indent

    if isinstance(obj, list):
        out = [spacing + "<L ["]
        for item in obj:
            out.append(_pretty_secs(item, indent + 1))
        out.append(spacing + "]>")
        return "\n".join(out)

    return spacing + repr(obj)


# ============================================================================
# HSMS Protocol Constants
# ============================================================================

class HSMSMessageType(IntEnum):
    DATA_MESSAGE = 0
    SELECT_REQ = 1
    SELECT_RSP = 2
    DESELECT_REQ = 3
    DESELECT_RSP = 4
    LINKTEST_REQ = 5
    LINKTEST_RSP = 6
    REJECT_REQ = 7
    SEPARATE_REQ = 9


class HSMSSelectStatus(IntEnum):
    SUCCESS = 0
    ALREADY_ACTIVE = 1
    NOT_READY = 2
    EXHAUSTED = 3


class HSMSDeselectStatus(IntEnum):
    SUCCESS = 0
    NOT_SELECTED = 1
    BUSY = 2


class HSMSRejectReason(IntEnum):
    NOT_SUPPORTED = 1
    NOT_SELECTED = 2
    MESSAGE_TOO_LONG = 3
    ENTITY_TOO_LONG = 4


# ============================================================================
# HSMS Header
# ============================================================================

@dataclass
class HSMSHeader:
    session_id: int
    stream: int
    function: int
    p_type: int
    s_type: int
    system_bytes: int

    @property
    def w_bit(self) -> bool:
        return (self.stream & 0x80) != 0

    @w_bit.setter
    def w_bit(self, value: bool):
        if value:
            self.stream |= 0x80
        else:
            self.stream &= 0x7F

    def to_bytes(self) -> bytes:
        return struct.pack(
            '>HBBBBI',
            self.session_id,
            self.stream,
            self.function,
            self.p_type,
            self.s_type,
            self.system_bytes
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> 'HSMSHeader':
        if len(data) < 10:
            raise ValueError(f"HSMS header must be 10 bytes, got {len(data)}")
        session_id, stream, function, p_type, s_type, system_bytes = struct.unpack('>HBBBBI', data[:10])
        return cls(session_id, stream, function, p_type, s_type, system_bytes)

    def __repr__(self) -> str:
        msg_type = HSMSMessageType(self.s_type).name if self.s_type in HSMSMessageType._value2member_map_ else f"Unknown({self.s_type})"
        if self.s_type == HSMSMessageType.DATA_MESSAGE:
            return f"HSMS<S{self.stream & 0x7F}F{self.function} W={self.w_bit} SYS={self.system_bytes}>"
        return f"HSMS<{msg_type} SYS={self.system_bytes}>"


# ============================================================================
# HSMS Connection
# ============================================================================

class HSMSConnection:
    def __init__(
        self,
        host: str,
        port: int,
        device_id: int = 0,
        session_id: int = 0,
        mode: str = 'active',
        connect_timeout: int = 30,
        reply_timeout: int = 10,
        t3_timeout: int = 120
    ):
        self.host = host
        self.port = port
        self.device_id = device_id
        self.session_id = session_id
        self.mode = mode.lower()
        self.connect_timeout = connect_timeout
        self.reply_timeout = reply_timeout
        self.t3_timeout = t3_timeout

        # Connection state
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.connected = False
        self.selected = False
        self._server: Optional[asyncio.AbstractServer] = None
        self._passive_connected = asyncio.Event()

        # Passive selection completion
        self._selected_event = asyncio.Event()

        # Max message length
        self.max_message_length = 10 * 1024 * 1024

        # Transaction tracking: randomize start to reduce collisions
        self._system_counter = secrets.randbits(32)

        # Pending replies: system_bytes -> (future, expected_types)
        # expected_types is a set of HSMSMessageType values OR None (accept any)
        self._pending_replies: Dict[int, Tuple[asyncio.Future, Optional[Set[int]]]] = {}

        # Callbacks
        self.on_message_received: Optional[Callable] = None
        self.on_connection_lost: Optional[Callable] = None

        # Background tasks
        self._receive_task: Optional[asyncio.Task] = None
        self._heartbeat_task: Optional[asyncio.Task] = None

        logger.info(f"HSMS Connection initialized: {host}:{port} (mode={mode})")

    # ------------------------------------------------------------------------
    # Connection Management
    # ------------------------------------------------------------------------

    async def connect(self) -> bool:
        try:
            if self.mode == 'active':
                logger.info(f"Connecting to {self.host}:{self.port} (active mode)...")
                self.reader, self.writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=self.connect_timeout
                )
            else:
                logger.info(f"Listening on {self.host}:{self.port} (passive mode)...")
                self._passive_connected.clear()
                self._selected_event.clear()

                self._server = await asyncio.start_server(
                    self._handle_client,
                    self.host,
                    self.port
                )

                try:
                    await asyncio.wait_for(self._passive_connected.wait(), timeout=self.connect_timeout)
                except asyncio.TimeoutError:
                    logger.error(f"No client connected within {self.connect_timeout}s")
                    self._server.close()
                    await self._server.wait_closed()
                    self._server = None
                    return False

            self.connected = True
            logger.info(f"TCP connection established to {self.host}:{self.port}")

            # Start receive loop
            self._receive_task = asyncio.create_task(self._receive_loop())

            # HSMS selection:
            if self.mode == "active":
                if await self.send_select():
                    logger.info("HSMS session selected successfully")
                    return True
                logger.error("HSMS session selection failed")
                await self.disconnect()
                return False
            else:
                # Passive: wait for incoming Select.req -> _handle_select_req sets selected_event
                try:
                    await asyncio.wait_for(self._selected_event.wait(), timeout=self.reply_timeout)
                    logger.info("HSMS session selected successfully (passive)")
                    return True
                except asyncio.TimeoutError:
                    logger.error("Select.req not received (passive)")
                    await self.disconnect()
                    return False

        except asyncio.TimeoutError:
            logger.error(f"Connection timeout after {self.connect_timeout}s")
            return False
        except Exception as e:
            logger.error(f"Connection failed: {e}")
            return False

    async def disconnect(self, skip_deselect: bool = False):
        if not self.connected and not self._server:
            return

        try:
            if self.selected and not skip_deselect:
                try:
                    await self.send_deselect()
                except Exception:
                    pass

            # Cancel pending futures
            pending_items = list(self._pending_replies.values())
            self._pending_replies.clear()
            for future, _expected in pending_items:
                if not future.done():
                    future.cancel()

            if self._receive_task:
                self._receive_task.cancel()
            if self._heartbeat_task:
                self._heartbeat_task.cancel()

            if self.writer:
                self.writer.close()
                try:
                    await self.writer.wait_closed()
                except Exception:
                    pass

            if self._server:
                self._server.close()
                await self._server.wait_closed()
                self._server = None

            self.connected = False
            self.selected = False
            self._selected_event.clear()
            logger.info("HSMS connection closed")

        except Exception as e:
            logger.error(f"Error during disconnect: {e}")
            self.connected = False
            self.selected = False
            self._selected_event.clear()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if self.connected:
            peer = writer.get_extra_info('peername')
            logger.warning(f"Rejecting duplicate connection from {peer}")
            writer.close()
            await writer.wait_closed()
            return

        self.reader = reader
        self.writer = writer
        self.connected = True
        self._passive_connected.set()
        logger.info(f"Client connected from {writer.get_extra_info('peername')}")

    # ------------------------------------------------------------------------
    # Control messages
    # ------------------------------------------------------------------------

    async def send_select(self) -> bool:
        header = HSMSHeader(
            session_id=0xFFFF,
            stream=0,
            function=0,
            p_type=0,
            s_type=HSMSMessageType.SELECT_REQ,
            system_bytes=self._get_next_system_bytes()
        )
        logger.debug(f"Sending Select.req: {header}")

        try:
            response = await self._send_control_message(header, expected_types={HSMSMessageType.SELECT_RSP})

            if response.s_type == HSMSMessageType.SELECT_RSP:
                status = response.function
                if status == HSMSSelectStatus.SUCCESS:
                    self.selected = True
                    self._selected_event.set()
                    logger.info("Select.rsp received: SUCCESS")
                    return True

                status_name = HSMSSelectStatus(status).name if status in HSMSSelectStatus._value2member_map_ else f"Unknown({status})"
                logger.error(f"Select.rsp received: {status_name}")
                return False

            logger.error(f"Unexpected response to Select.req: {response}")
            return False

        except asyncio.TimeoutError:
            logger.error("Select.req timeout")
            return False
        except Exception as e:
            logger.error(f"Select.req failed: {e}")
            return False

    async def send_deselect(self) -> bool:
        header = HSMSHeader(
            session_id=0xFFFF,
            stream=0,
            function=0,
            p_type=0,
            s_type=HSMSMessageType.DESELECT_REQ,
            system_bytes=self._get_next_system_bytes()
        )
        logger.debug(f"Sending Deselect.req: {header}")

        try:
            response = await self._send_control_message(header, expected_types={HSMSMessageType.DESELECT_RSP})

            if response.s_type == HSMSMessageType.DESELECT_RSP:
                status = response.function
                if status == HSMSDeselectStatus.SUCCESS:
                    self.selected = False
                    logger.info("Deselect.rsp received: SUCCESS")
                    return True

                status_name = HSMSDeselectStatus(status).name if status in HSMSDeselectStatus._value2member_map_ else f"Unknown({status})"
                logger.error(f"Deselect.rsp received: {status_name}")
                return False

            logger.error(f"Unexpected response to Deselect.req: {response}")
            return False

        except asyncio.TimeoutError:
            logger.error("Deselect.req timeout")
            return False
        except Exception as e:
            logger.error(f"Deselect.req failed: {e}")
            return False

    async def send_linktest(self) -> bool:
        header = HSMSHeader(
            session_id=0xFFFF,
            stream=0,
            function=0,
            p_type=0,
            s_type=HSMSMessageType.LINKTEST_REQ,
            system_bytes=self._get_next_system_bytes()
        )
        logger.debug(f"Sending Linktest.req: {header}")

        try:
            response = await self._send_control_message(header, expected_types={HSMSMessageType.LINKTEST_RSP})
            if response.s_type == HSMSMessageType.LINKTEST_RSP:
                logger.debug("Linktest.rsp received")
                return True

            logger.error(f"Unexpected response to Linktest.req: {response}")
            return False

        except asyncio.TimeoutError:
            logger.warning("Linktest.req timeout")
            return False
        except Exception as e:
            logger.error(f"Linktest.req failed: {e}")
            return False

    # ------------------------------------------------------------------------
    # Data messages
    # ------------------------------------------------------------------------

    async def send_data_message(self, stream: int, function: int, wait_bit: bool, data: bytes = b'') -> Optional[Tuple[HSMSHeader, bytes]]:
        if not self.selected:
            raise RuntimeError("HSMS session not selected")

        header = HSMSHeader(
            session_id=self.session_id,
            stream=stream,
            function=function,
            p_type=0,
            s_type=HSMSMessageType.DATA_MESSAGE,
            system_bytes=self._get_next_system_bytes()
        )
        header.w_bit = wait_bit

        logger.debug(f"Sending data message: {header}, data length={len(data)}")

        if wait_bit:
            loop = asyncio.get_running_loop()
            future = loop.create_future()
            self._pending_replies[header.system_bytes] = (future, {HSMSMessageType.DATA_MESSAGE})

            try:
                await self._send_message(header, data)
                reply_header, reply_data = await asyncio.wait_for(future, timeout=self.reply_timeout)
                logger.debug(f"Received reply: {reply_header}, data length={len(reply_data)}")
                return reply_header, reply_data
            finally:
                self._pending_replies.pop(header.system_bytes, None)

        await self._send_message(header, data)
        return None

    # ------------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------------

    def _get_next_system_bytes(self) -> int:
        self._system_counter = (self._system_counter + 1) % 0x100000000
        return self._system_counter

    async def _send_message(self, header: HSMSHeader, data: bytes = b''):
        if not self.writer:
            raise RuntimeError("Not connected")

        message_length = 10 + len(data)
        message = struct.pack('>I', message_length) + header.to_bytes() + data
        self.writer.write(message)
        await self.writer.drain()

    async def _send_control_message(self, header: HSMSHeader, expected_types: Optional[Set[int]] = None) -> HSMSHeader:
        system_bytes = header.system_bytes
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        self._pending_replies[system_bytes] = (future, expected_types)

        try:
            await self._send_message(header)
            reply_header = await asyncio.wait_for(future, timeout=self.reply_timeout)
            return reply_header
        finally:
            self._pending_replies.pop(system_bytes, None)

    async def send_reply(self, original_header: HSMSHeader, reply_stream: int, reply_function: int, data: bytes = b''):
        header = HSMSHeader(
            session_id=self.session_id,
            stream=reply_stream,
            function=reply_function,
            p_type=0,
            s_type=HSMSMessageType.DATA_MESSAGE,
            system_bytes=original_header.system_bytes
        )
        await self._send_message(header, data)

    async def _invoke_callback(self, callback: Optional[Callable], *args):
        if callback is None:
            return
        if inspect.iscoroutinefunction(callback):
            await callback(*args)
        else:
            callback(*args)

    async def _receive_loop(self):
        logger.info("Receive loop started")
        try:
            while self.connected and self.reader:
                length_bytes = await self.reader.readexactly(4)
                message_length = struct.unpack('>I', length_bytes)[0]

                if message_length < 10:
                    logger.error(f"Invalid message length {message_length} (minimum 10)")
                    break
                if message_length > self.max_message_length:
                    logger.error(f"Message length {message_length} exceeds limit {self.max_message_length}, dropping connection")
                    break

                message_data = await self.reader.readexactly(message_length)
                header = HSMSHeader.from_bytes(message_data[:10])
                data = message_data[10:] if len(message_data) > 10 else b''

                logger.info(f"RX HEADER: {header}")
                logger.info(f"RX DATA LENGTH: {len(data)}")

                if data:
                    # ---- RAW HEX DUMP ----
                    logger.info("RX RAW DATA (HEX):\n" + format_bytes(data))

                    # ---- TRY DECODE SECS-II ----
                    ok, decoded = _safe_decode_secs2(data)

                    if ok:
                        logger.info("RX DECODED SECS-II:\n" + _pretty_secs(decoded))
                    else:
                        logger.warning(f"SECS-II decode failed: {decoded}")

                await self._handle_received_message(header, data)

        except asyncio.CancelledError:
            logger.info("Receive loop cancelled")
            return
        except asyncio.IncompleteReadError:
            logger.error("Connection closed by peer")
        except Exception as e:
            logger.error(f"Error in receive loop: {e}")

        self.connected = False
        await self._invoke_callback(self.on_connection_lost)

    async def _handle_received_message(self, header: HSMSHeader, data: bytes):
        pending = self._pending_replies.get(header.system_bytes)
        if pending:
            future, expected = pending
            if (expected is None) or (header.s_type in expected):
                if not future.done():
                    if header.s_type == HSMSMessageType.DATA_MESSAGE:
                        future.set_result((header, data))
                    else:
                        future.set_result(header)
                return

        if header.s_type == HSMSMessageType.SELECT_REQ:
            await self._handle_select_req(header)
        elif header.s_type == HSMSMessageType.DESELECT_REQ:
            await self._handle_deselect_req(header)
        elif header.s_type == HSMSMessageType.LINKTEST_REQ:
            await self._handle_linktest_req(header)
        elif header.s_type == HSMSMessageType.SEPARATE_REQ:
            await self._handle_separate_req(header)
        elif header.s_type == HSMSMessageType.DATA_MESSAGE:
            await self._invoke_callback(self.on_message_received, header, data)
        else:
            logger.warning(f"Unhandled message type: {header}")

    async def _handle_select_req(self, header: HSMSHeader):
        logger.info("Received Select.req")
        response = HSMSHeader(
            session_id=header.session_id,
            stream=0,
            function=HSMSSelectStatus.SUCCESS,
            p_type=0,
            s_type=HSMSMessageType.SELECT_RSP,
            system_bytes=header.system_bytes
        )
        await self._send_message(response)
        self.selected = True
        self._selected_event.set()
        logger.info("Sent Select.rsp: SUCCESS")

    async def _handle_deselect_req(self, header: HSMSHeader):
        logger.info("Received Deselect.req")
        response = HSMSHeader(
            session_id=header.session_id,
            stream=0,
            function=HSMSDeselectStatus.SUCCESS,
            p_type=0,
            s_type=HSMSMessageType.DESELECT_RSP,
            system_bytes=header.system_bytes
        )
        await self._send_message(response)
        self.selected = False
        logger.info("Sent Deselect.rsp: SUCCESS")

    async def _handle_linktest_req(self, header: HSMSHeader):
        logger.debug("Received Linktest.req")
        response = HSMSHeader(
            session_id=header.session_id,
            stream=0,
            function=0,
            p_type=0,
            s_type=HSMSMessageType.LINKTEST_RSP,
            system_bytes=header.system_bytes
        )
        await self._send_message(response)
        logger.debug("Sent Linktest.rsp")

    async def _handle_separate_req(self, header: HSMSHeader):
        logger.warning("Received Separate.req - closing connection")
        await self.disconnect(skip_deselect=True)

    # ------------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------------

    async def start_heartbeat(self, interval: int = 60):
        async def heartbeat_loop():
            try:
                while self.selected:
                    await asyncio.sleep(interval)
                    try:
                        ok = await self.send_linktest()
                        if not ok:
                            logger.error("Heartbeat failed - connection may be lost")
                            await self._invoke_callback(self.on_connection_lost)
                            break
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        logger.error(f"Heartbeat error: {e}")
                        break
            except asyncio.CancelledError:
                logger.debug("Heartbeat loop cancelled")

        self._heartbeat_task = asyncio.create_task(heartbeat_loop())
        logger.info(f"Heartbeat started with {interval}s interval")