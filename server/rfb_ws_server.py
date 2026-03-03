#!/usr/bin/env python3
"""
RFB (VNC) 双协议服务器 — noVNC + dart_rfb 同时支持

实现 RFB Protocol 3.8 (RFC 6143)，同时提供两种传输层：
  - WebSocket 端口 (--ws-port):  供 noVNC 浏览器客户端连接
  - TCP 端口     (--tcp-port):  供 Flutter dart_rfb 客户端连接

两种客户端共享同一个帧缓冲区数据流（FramebufferHub）。

功能特性:
  - 屏幕共享模式: 捕获并共享 Mac 真实桌面 + 鼠标转发
  - 测试画面模式: 彩色渐变 + RGB 色块 + 动画圆圈
  - 共享数据流: 所有客户端同步查看相同画面
  - Security: None / VNC Authentication
  - Encoding: Raw (BGRA8888, 32bpp)

用法:
  python3 rfb_ws_server.py                              # 测试画面 (双端口)
  python3 rfb_ws_server.py --screen                     # 共享 Mac 屏幕
  python3 rfb_ws_server.py --screen --password abc      # 密码认证
  python3 rfb_ws_server.py --screen --scale 0.5         # 缩放 50%
  python3 rfb_ws_server.py --ws-port 5900 --tcp-port 5901
  python3 rfb_ws_server.py --no-ws                      # 仅 TCP
  python3 rfb_ws_server.py --no-tcp                     # 仅 WebSocket

客户端连接:
  noVNC 浏览器:  noVNC/vnc_lite.html?host=127.0.0.1&port=5900&encrypt=0
  Flutter app:   host=127.0.0.1  port=5901  password=abc
"""

from __future__ import annotations

import argparse
import asyncio
import http
import logging
import math
import os
import struct
import sys
import threading
import time
from abc import ABC, abstractmethod
from typing import Optional

import numpy as np

# ---------------------------------------------------------------------------
# Optional: VNC Authentication (DES)
# ---------------------------------------------------------------------------
try:
    import pyDes

    HAS_DES = True
except ImportError:
    HAS_DES = False

# ---------------------------------------------------------------------------
# Optional: 屏幕捕获 (mss)
# ---------------------------------------------------------------------------
try:
    import mss

    HAS_MSS = True
except ImportError:
    HAS_MSS = False

# ---------------------------------------------------------------------------
# Optional: macOS 鼠标转发 (Quartz)
# ---------------------------------------------------------------------------
try:
    import Quartz

    HAS_QUARTZ = True
except ImportError:
    HAS_QUARTZ = False

# ---------------------------------------------------------------------------
# WebSockets
# ---------------------------------------------------------------------------
try:
    import websockets
    import websockets.server
    from websockets.exceptions import ConnectionClosed

    HAS_WEBSOCKETS = True
except ImportError:
    HAS_WEBSOCKETS = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)
logger = logging.getLogger("RFB-Server")

# ---------------------------------------------------------------------------
# RFB Protocol Constants
# ---------------------------------------------------------------------------
RFB_VERSION = b"RFB 003.008\n"

SECURITY_NONE = 1
SECURITY_VNC_AUTH = 2

MSG_SET_PIXEL_FORMAT = 0
MSG_SET_ENCODINGS = 2
MSG_FB_UPDATE_REQUEST = 3
MSG_KEY_EVENT = 4
MSG_POINTER_EVENT = 5
MSG_CLIENT_CUT_TEXT = 6

MSG_FB_UPDATE = 0
ENC_RAW = 0

TARGET_FPS = 30
FRAME_INTERVAL = 1.0 / TARGET_FPS


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  Helper Utilities                                                      ║
# ╚═════════════════════════════════════════════════════════════════════════╝


def _reverse_bits(byte_val: int) -> int:
    result = 0
    for i in range(8):
        if byte_val & (1 << i):
            result |= 1 << (7 - i)
    return result


def vnc_des_encrypt(password: str, challenge: bytes) -> bytes:
    """VNC DES 挑战-响应加密。"""
    key = password.encode("latin-1")[:8].ljust(8, b"\x00")
    key = bytes(_reverse_bits(b) for b in key)
    des = pyDes.des(key, pyDes.ECB)
    return des.encrypt(challenge[:8]) + des.encrypt(challenge[8:16])


def _get_local_ips() -> list[str]:
    import socket

    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return ips


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  RFBTransport — 传输层抽象基类                                           ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class RFBTransport(ABC):
    """
    RFB 传输层抽象接口。

    RFB 协议逻辑与底层传输（TCP / WebSocket）完全解耦，
    所有传输实现只需提供 read / send 两个方法。
    """

    @abstractmethod
    async def read(self, count: int) -> bytes:
        """精确读取 count 字节。"""

    @abstractmethod
    async def send(self, data: bytes) -> None:
        """发送字节数据。"""

    @property
    def remote_address(self) -> str:
        return "unknown"


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  WebSocketTransport                                                    ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class _WsStreamBuffer:
    """将 WebSocket 帧式消息聚合为连续字节流。"""

    def __init__(self, websocket):
        self._ws = websocket
        self._buf = bytearray()

    async def read(self, count: int) -> bytes:
        while len(self._buf) < count:
            try:
                msg = await self._ws.recv()
                if isinstance(msg, str):
                    msg = msg.encode("latin-1")
                self._buf.extend(msg)
            except ConnectionClosed:
                raise ConnectionError("WebSocket 连接已关闭")
        data = bytes(self._buf[:count])
        del self._buf[:count]
        return data


class WebSocketTransport(RFBTransport):
    """基于 websockets 库的传输层实现。"""

    def __init__(self, websocket):
        self._ws = websocket
        self._stream = _WsStreamBuffer(websocket)

    async def read(self, count: int) -> bytes:
        return await self._stream.read(count)

    async def send(self, data: bytes) -> None:
        await self._ws.send(data)

    @property
    def remote_address(self) -> str:
        addr = self._ws.remote_address
        return f"{addr[0]}:{addr[1]}" if addr else "ws-client"


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  TcpTransport                                                          ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class TcpTransport(RFBTransport):
    """基于 asyncio StreamReader/StreamWriter 的 TCP 传输层实现。"""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        self._reader = reader
        self._writer = writer

    async def read(self, count: int) -> bytes:
        try:
            data = await self._reader.readexactly(count)
            return data
        except asyncio.IncompleteReadError:
            raise ConnectionError("TCP 连接已关闭")

    async def send(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    def close(self):
        try:
            self._writer.close()
        except Exception:
            pass

    @property
    def remote_address(self) -> str:
        try:
            addr = self._writer.get_extra_info("peername")
            return f"{addr[0]}:{addr[1]}" if addr else "tcp-client"
        except Exception:
            return "tcp-client"


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  TestFramebuffer — 动态测试画面                                          ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class TestFramebuffer:
    """
    生成用于测试的动态帧缓冲区。

    特性:
      - 彩色渐变背景 + 白色网格线
      - RGB 色块 (验证颜色通道)
      - 中心动画圆圈 (验证帧刷新)
      - 红色光标跟踪 + 点击标记
    """

    def __init__(self, width: int, height: int):
        self.width = width
        self.height = height
        self.cursor_x = width // 2
        self.cursor_y = height // 2
        self.click_markers: list[tuple[int, int, float]] = []
        self._lock = threading.Lock()
        self._buffer = np.zeros((height, width, 4), dtype=np.uint8)
        self._generate_background()
        self._background = self._buffer.copy()

    def _generate_background(self):
        w, h = self.width, self.height
        buf = self._buffer
        y_coords = np.arange(h, dtype=np.float32).reshape(-1, 1)
        x_coords = np.arange(w, dtype=np.float32).reshape(1, -1)

        buf[:, :, 0] = np.clip(
            (x_coords + y_coords) * 128 / (w + h), 30, 220
        ).astype(np.uint8)
        buf[:, :, 1] = np.clip(y_coords * 200 / h + 55, 55, 255).astype(np.uint8)
        buf[:, :, 2] = np.clip(x_coords * 200 / w + 55, 55, 255).astype(np.uint8)
        buf[:, :, 3] = 255

        for y in range(0, h, 100):
            buf[y : y + 1, :] = [200, 200, 200, 255]
        for x in range(0, w, 100):
            buf[:, x : x + 1] = [200, 200, 200, 255]

        bh, bw, m = min(80, h // 8), min(120, w // 8), 20
        test_colors = [
            [0, 0, 255, 255], [0, 255, 0, 255], [255, 0, 0, 255],
            [0, 255, 255, 255], [255, 255, 255, 255], [128, 128, 128, 255],
        ]
        for i, color in enumerate(test_colors):
            x1 = m + i * (bw + m)
            x2 = x1 + bw
            y1, y2 = m, m + bh
            if x2 < w and y2 < h:
                buf[y1:y2, x1:x2] = color
                buf[y1 : y1 + 12, x1:x2] = [255, 255, 255, 255]

        cx, cy = w // 2, h // 2
        buf[max(0, cy - 1) : cy + 2, max(0, cx - 40) : min(w, cx + 40)] = [
            128, 128, 128, 255,
        ]
        buf[max(0, cy - 40) : min(h, cy + 40), max(0, cx - 1) : cx + 2] = [
            128, 128, 128, 255,
        ]
        info_y = h - 40
        if info_y > 0:
            buf[info_y : info_y + 40, :] = [40, 30, 20, 255]

    def render_frame(self):
        with self._lock:
            np.copyto(self._buffer, self._background)
            t = time.time()
            w, h = self.width, self.height
            cx, cy = w // 2, h // 2

            radius = 60 + int(25 * math.sin(t * 1.5))
            y_idx = np.arange(max(0, cy - 100), min(h, cy + 100)).reshape(-1, 1)
            x_idx = np.arange(max(0, cx - 100), min(w, cx + 100)).reshape(1, -1)
            dist = np.sqrt((x_idx - cx) ** 2 + (y_idx - cy) ** 2)
            ring_mask = np.abs(dist - radius) < 3
            ring_r = int(127 + 127 * math.sin(t))
            ring_g = int(127 + 127 * math.sin(t + 2.09))
            ring_b = int(127 + 127 * math.sin(t + 4.18))
            ys, xs = max(0, cy - 100), max(0, cx - 100)
            self._buffer[ys : ys + ring_mask.shape[0], xs : xs + ring_mask.shape[1]][
                ring_mask
            ] = [ring_b, ring_g, ring_r, 255]

            now = time.time()
            active = []
            for mx, my, mt in self.click_markers:
                age = now - mt
                if age < 3.0:
                    active.append((mx, my, mt))
                    alpha = max(0, min(255, int(255 * (1.0 - age / 3.0))))
                    cr = 10
                    y1, y2 = max(0, my - cr), min(h, my + cr)
                    x1, x2 = max(0, mx - cr), min(w, mx + cr)
                    if y2 > y1 and x2 > x1:
                        yy = np.arange(y1, y2).reshape(-1, 1)
                        xx = np.arange(x1, x2).reshape(1, -1)
                        cmask = (xx - mx) ** 2 + (yy - my) ** 2 < cr**2
                        self._buffer[y1:y2, x1:x2][cmask] = [0, alpha, alpha, 255]
            self.click_markers = active

            cur_x, cur_y = self.cursor_x, self.cursor_y
            arm = 18
            self._buffer[
                max(0, cur_y - 1) : min(h, cur_y + 2),
                max(0, cur_x - arm) : min(w, cur_x + arm),
            ] = [0, 0, 255, 255]
            self._buffer[
                max(0, cur_y - arm) : min(h, cur_y + arm),
                max(0, cur_x - 1) : min(w, cur_x + 2),
            ] = [0, 0, 255, 255]

    def get_rectangle(self, x: int, y: int, w: int, h: int) -> bytes:
        with self._lock:
            x2 = min(x + w, self.width)
            y2 = min(y + h, self.height)
            return bytes(self._buffer[y:y2, x:x2].tobytes())

    def update_cursor(self, x: int, y: int, button_down: bool = False):
        with self._lock:
            self.cursor_x = max(0, min(x, self.width - 1))
            self.cursor_y = max(0, min(y, self.height - 1))
            if button_down:
                self.click_markers.append((self.cursor_x, self.cursor_y, time.time()))


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  ScreenFramebuffer — 实时 macOS 屏幕捕获                                 ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class ScreenFramebuffer:
    """
    实时捕获 macOS 屏幕的帧缓冲区。

    需要:
      - mss 库 (pip install mss)
      - macOS「屏幕录制」权限

    可选:
      - pyobjc-framework-Quartz: 鼠标转发 (需要「辅助功能」权限)
    """

    def __init__(self, scale: Optional[float] = None, forward_input: bool = True):
        if not HAS_MSS:
            raise RuntimeError("需要 mss 库。请运行: pip install mss")
        self._sct = mss.mss()
        self._monitor = self._sct.monitors[1]

        test_img = self._sct.grab(self._monitor)
        native_w, native_h = test_img.width, test_img.height
        logical_w, logical_h = self._monitor["width"], self._monitor["height"]
        retina_factor = native_w / logical_w

        if scale is None:
            scale = 1.0 / retina_factor if retina_factor > 1.0 else 1.0

        self.scale = scale
        self.native_width, self.native_height = native_w, native_h
        self.width = int(native_w * scale)
        self.height = int(native_h * scale)
        self._vnc_to_logical_x = logical_w / self.width
        self._vnc_to_logical_y = logical_h / self.height

        self.cursor_x = self.width // 2
        self.cursor_y = self.height // 2
        self.click_markers: list = []
        self._lock = threading.Lock()
        self._left_button_down = False
        self._forward_input = forward_input and HAS_QUARTZ
        self._buffer = np.zeros((self.height, self.width, 4), dtype=np.uint8)

        if self.scale != 1.0:
            self._y_indices = np.linspace(0, native_h - 1, self.height, dtype=int)
            self._x_indices = np.linspace(0, native_w - 1, self.width, dtype=int)
        else:
            self._y_indices = None
            self._x_indices = None

        logger.info(
            f"屏幕捕获初始化: 物理 {native_w}x{native_h}, "
            f"Retina {retina_factor:.1f}x, "
            f"VNC 输出 {self.width}x{self.height} (scale={scale:.2f})"
        )
        if self._forward_input:
            logger.info("鼠标转发: 已启用 (Quartz)")
        elif forward_input and not HAS_QUARTZ:
            logger.warning("鼠标转发: 不可用 — 请安装 pyobjc-framework-Quartz")

    def render_frame(self):
        with self._lock:
            img = self._sct.grab(self._monitor)
            frame = np.array(img, dtype=np.uint8)
            if self._y_indices is not None:
                frame = frame[np.ix_(self._y_indices, self._x_indices)]
            np.copyto(self._buffer, frame)

    def get_rectangle(self, x: int, y: int, w: int, h: int) -> bytes:
        with self._lock:
            x2 = min(x + w, self.width)
            y2 = min(y + h, self.height)
            return bytes(self._buffer[y:y2, x:x2].tobytes())

    def update_cursor(self, x: int, y: int, button_down: bool = False):
        prev_down = self._left_button_down
        self._left_button_down = button_down
        with self._lock:
            self.cursor_x = max(0, min(x, self.width - 1))
            self.cursor_y = max(0, min(y, self.height - 1))
        if self._forward_input:
            self._do_forward_mouse(x, y, button_down, prev_down)

    def _do_forward_mouse(self, x, y, button_down, prev_down):
        try:
            lx = x * self._vnc_to_logical_x
            ly = y * self._vnc_to_logical_y
            point = Quartz.CGPoint(lx, ly)
            if button_down and not prev_down:
                evt_type = Quartz.kCGEventLeftMouseDown
            elif not button_down and prev_down:
                evt_type = Quartz.kCGEventLeftMouseUp
            elif button_down:
                evt_type = Quartz.kCGEventLeftMouseDragged
            else:
                evt_type = Quartz.kCGEventMouseMoved
            event = Quartz.CGEventCreateMouseEvent(
                None, evt_type, point, Quartz.kCGMouseButtonLeft
            )
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, event)
        except Exception as e:
            logger.debug(f"鼠标转发失败: {e}")


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  FramebufferHub — 共享帧缓冲区中枢                                        ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class FramebufferHub:
    """
    管理共享帧缓冲区，所有客户端（TCP + WebSocket）共享同一数据流。

    工作原理:
      - 后台异步任务以 TARGET_FPS 帧率循环渲染帧
      - 每帧就绪后通过 asyncio.Condition 广播通知所有等待客户端
      - 客户端收到通知后读取帧数据发送给各自的客户端
    """

    def __init__(self, framebuffer):
        self.fb = framebuffer
        self._condition: Optional[asyncio.Condition] = None
        self._frame_serial = 0
        self._running = False

    def setup(self):
        """在 asyncio 事件循环启动后调用。"""
        self._condition = asyncio.Condition()

    async def run_capture_loop(self):
        """后台帧捕获循环（asyncio 任务）。"""
        self._running = True
        logger.info(f"帧捕获循环已启动 (目标帧率: {TARGET_FPS} fps)")
        loop = asyncio.get_event_loop()
        while self._running:
            t_start = loop.time()
            await loop.run_in_executor(None, self.fb.render_frame)
            async with self._condition:
                self._frame_serial += 1
                self._condition.notify_all()
            elapsed = loop.time() - t_start
            await asyncio.sleep(max(0, FRAME_INTERVAL - elapsed))

    async def wait_for_next_frame(self, last_serial: int) -> int:
        """阻塞等待比 last_serial 更新的帧，返回新帧 serial。"""
        async with self._condition:
            while self._frame_serial <= last_serial:
                await self._condition.wait()
            return self._frame_serial

    def stop(self):
        self._running = False


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  RFBSession — 传输无关的 RFB 会话处理器                                   ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class RFBSession:
    """
    传输无关的 RFB 3.8 会话处理器。

    接受任意 RFBTransport 实现（WebSocket 或 TCP），
    执行相同的握手流程和消息循环逻辑。
    """

    def __init__(
        self,
        transport: RFBTransport,
        hub: FramebufferHub,
        password: Optional[str] = None,
    ):
        self._t = transport
        self._hub = hub
        self._fb = hub.fb
        self._password = password
        self._supported_encodings: list[int] = [ENC_RAW]
        self._send_lock = asyncio.Lock()

    async def run(self):
        """主入口：握手 → 消息循环。"""
        addr = self._t.remote_address
        logger.info(f"客户端连接: {addr}")
        try:
            await self._handshake()
            logger.info(f"握手完成: {addr}")
            await self._message_loop()
        except ConnectionError as e:
            logger.info(f"客户端 {addr} 断开: {e}")
        except Exception as e:
            # 兼容 WebSocket ConnectionClosed 异常
            if "ConnectionClosed" in type(e).__name__ or "connection" in str(e).lower():
                logger.info(f"客户端 {addr} 连接关闭")
            else:
                logger.error(f"处理客户端 {addr} 异常: {e}", exc_info=True)
        finally:
            logger.info(f"客户端 {addr} 会话结束")

    # ── RFB 握手 ──────────────────────────────────────────────────────

    async def _handshake(self):
        await self._t.send(RFB_VERSION)
        client_ver = await self._t.read(12)
        logger.info(
            f"客户端版本: "
            f"{client_ver.decode('ascii', errors='replace').strip()}"
        )

        if self._password:
            await self._security_with_password()
        else:
            await self._security_none()

        shared_flag = struct.unpack("!B", await self._t.read(1))[0]
        logger.info(f"ClientInit shared={shared_flag}")

        await self._send_server_init()

    async def _security_none(self):
        await self._t.send(struct.pack("!BB", 1, SECURITY_NONE))
        chosen = struct.unpack("!B", await self._t.read(1))[0]
        logger.info(f"客户端选择安全类型: {chosen} (None)")
        await self._t.send(struct.pack("!I", 0))

    async def _security_with_password(self):
        if not HAS_DES:
            raise RuntimeError("需要 pyDes。请运行: pip install pyDes")
        await self._t.send(struct.pack("!BB", 1, SECURITY_VNC_AUTH))
        chosen = struct.unpack("!B", await self._t.read(1))[0]
        logger.info(f"客户端选择安全类型: {chosen} (VNC Auth)")
        if chosen != SECURITY_VNC_AUTH:
            await self._t.send(struct.pack("!I", 1))
            raise ConnectionError(f"不支持的安全类型: {chosen}")
        challenge = os.urandom(16)
        await self._t.send(challenge)
        response = await self._t.read(16)
        expected = vnc_des_encrypt(self._password, challenge)
        if response == expected:
            await self._t.send(struct.pack("!I", 0))
            logger.info("VNC 认证成功")
        else:
            await self._t.send(struct.pack("!I", 1))
            reason = b"Authentication failed"
            await self._t.send(struct.pack("!I", len(reason)) + reason)
            raise ConnectionError("VNC 认证失败: 密码错误")

    async def _send_server_init(self):
        w, h = self._fb.width, self._fb.height
        pixel_format = struct.pack(
            "!BBBBHHHBBBxxx",
            32, 24, 0, 1,   # bpp, depth, big-endian, true-color
            255, 255, 255,   # r/g/b max
            16, 8, 0,        # r/g/b shift
        )
        name = b"RFB Shared Server"
        msg = (
            struct.pack("!HH", w, h)
            + pixel_format
            + struct.pack("!I", len(name))
            + name
        )
        await self._t.send(msg)
        logger.info(f"ServerInit: {w}x{h} BGRA8888")

    # ── 消息循环 ──────────────────────────────────────────────────────

    async def _message_loop(self):
        handlers = {
            MSG_SET_PIXEL_FORMAT:  self._on_set_pixel_format,
            MSG_SET_ENCODINGS:     self._on_set_encodings,
            MSG_FB_UPDATE_REQUEST: self._on_fb_update_request,
            MSG_KEY_EVENT:         self._on_key_event,
            MSG_POINTER_EVENT:     self._on_pointer_event,
            MSG_CLIENT_CUT_TEXT:   self._on_client_cut_text,
        }
        while True:
            type_byte = await self._t.read(1)
            msg_type = struct.unpack("!B", type_byte)[0]
            handler = handlers.get(msg_type)
            if handler:
                await handler()
            else:
                logger.warning(f"未知消息类型: {msg_type}")
                break

    # ── 消息处理 ──────────────────────────────────────────────────────

    async def _on_set_pixel_format(self):
        data = await self._t.read(19)
        pf = struct.unpack_from("!BBBBHHHBBBxxx", data, 3)
        logger.info(
            f"SetPixelFormat: bpp={pf[0]} depth={pf[1]} "
            f"big-endian={pf[2]} true-color={pf[3]}"
        )

    async def _on_set_encodings(self):
        data = await self._t.read(3)
        count = struct.unpack_from("!xH", data)[0]
        enc_data = await self._t.read(count * 4)
        encodings = [
            struct.unpack_from("!i", enc_data, i * 4)[0] for i in range(count)
        ]
        self._supported_encodings = encodings
        logger.info(f"SetEncodings: {encodings}")

    async def _on_fb_update_request(self):
        """
        收到 FramebufferUpdateRequest：
          等待共享帧缓冲区的下一帧后，发送 Raw 编码矩形。
        """
        data = await self._t.read(9)
        incremental, x, y, w, h = struct.unpack("!BHHHH", data)

        x = min(x, self._fb.width)
        y = min(y, self._fb.height)
        w = min(w, self._fb.width - x)
        h = min(h, self._fb.height - y)
        if w == 0 or h == 0:
            return

        current_serial = self._hub._frame_serial
        await self._hub.wait_for_next_frame(current_serial)

        pixel_data = self._fb.get_rectangle(x, y, w, h)
        header = struct.pack("!BxH", MSG_FB_UPDATE, 1)
        rect_header = struct.pack("!HHHHi", x, y, w, h, ENC_RAW)

        async with self._send_lock:
            await self._t.send(header + rect_header + pixel_data)

    async def _on_key_event(self):
        data = await self._t.read(7)
        down_flag, key = struct.unpack("!BxxI", data)
        logger.debug(f"KeyEvent: key={key:#x} down={down_flag}")

    async def _on_pointer_event(self):
        data = await self._t.read(5)
        button_mask, x, y = struct.unpack("!BHH", data)
        button1_down = bool(button_mask & 1)
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._fb.update_cursor, x, y, button1_down)
        logger.debug(f"PointerEvent: ({x},{y}) buttons={button_mask:#04x}")

    async def _on_client_cut_text(self):
        data = await self._t.read(7)
        length = struct.unpack("!xxxI", data)[0]
        text_data = await self._t.read(length)
        logger.info(
            f"ClientCutText: {text_data.decode('latin-1', errors='replace')}"
        )


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  HTTP 静态文件服务 + noVNC 托管                                           ║
# ╚═════════════════════════════════════════════════════════════════════════╝

import mimetypes
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlencode

# MIME 类型映射补充
_EXTRA_MIME = {
    ".js":   "application/javascript",
    ".mjs":  "application/javascript",
    ".css":  "text/css",
    ".html": "text/html; charset=utf-8",
    ".htm":  "text/html; charset=utf-8",
    ".png":  "image/png",
    ".ico":  "image/x-icon",
    ".svg":  "image/svg+xml",
    ".woff2":"font/woff2",
    ".woff": "font/woff",
    ".json": "application/json",
    ".map":  "application/json",
}

# 无 noVNC 时的降级引导页
_FALLBACK_HTML = """\
<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<title>RFB 服务器</title>
<style>
  body{{font-family:-apple-system,sans-serif;background:#1a1a2e;color:#e0e0e0;
    display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}
  .card{{background:#16213e;border-radius:16px;padding:36px;max-width:560px;
    width:100%;box-shadow:0 8px 32px rgba(0,0,0,.4)}}
  h1{{color:#4fc3f7;font-size:1.6rem;margin-bottom:4px}}
  .warn{{background:#3e2723;border:1px solid #bf360c;color:#ffccbc;
    border-radius:8px;padding:14px 16px;margin:20px 0;font-size:.9rem}}
  code{{background:#0d1117;color:#79c0ff;padding:10px 14px;border-radius:8px;
    display:block;font-size:.9rem;margin:8px 0;border:1px solid #30363d;
    word-break:break-all}}
  .ok{{background:#0d3321;border:1px solid #1b5e20;color:#a5d6a7;
    border-radius:8px;padding:12px 16px;font-size:.9rem;margin-top:16px}}
</style></head><body>
<div class="card">
  <h1>RFB 双协议服务器</h1>
  <div class="warn">
    ⚠ 未找到 noVNC 目录，无法自动提供 VNC 浏览器界面。<br>
    请在项目目录克隆 noVNC，或用 <code>--novnc-path</code> 指定路径：
    <code>git clone https://github.com/novnc/noVNC.git {novnc_hint}</code>
    克隆后重启服务器，浏览器将自动打开 VNC 查看器。
  </div>
  <div class="ok">
    ✅ WebSocket 端点正常运行<br>
    <strong>ws://127.0.0.1:{ws_port}/</strong>（供已有 noVNC 的客户端连接）
  </div>
  <div class="ok" style="margin-top:8px">
    ✅ TCP RFB 端口：<strong>{tcp_port}</strong>（Flutter dart_rfb 客户端）<br>
    Host: 127.0.0.1 &nbsp; Port: {tcp_port} &nbsp; Password: {pw_hint}
  </div>
</div></body></html>
"""


def _find_novnc(novnc_path: Optional[str]) -> Optional[Path]:
    """按优先级查找 noVNC 目录。"""
    # 1. 命令行指定路径
    if novnc_path:
        p = Path(novnc_path)
        if p.is_dir() and (p / "vnc_lite.html").exists():
            return p
        logger.warning(f"--novnc-path 指定的目录无效: {novnc_path}")
        return None

    # 2. 自动搜索常见相对位置（相对于本脚本所在目录）
    script_dir = Path(__file__).parent
    candidates = [
        script_dir / "noVNC",
        script_dir / "novnc",
        script_dir.parent / "noVNC",
        script_dir.parent / "novnc",
        Path.cwd() / "noVNC",
        Path.cwd() / "novnc",
    ]
    for p in candidates:
        if p.is_dir() and (p / "vnc_lite.html").exists():
            logger.info(f"自动检测到 noVNC 目录: {p}")
            return p
    return None


def _make_http_handler(
    ws_port: int,
    tcp_port: int,
    password: Optional[str],
    novnc_dir: Optional[Path],
):
    """
    构造 WebSocket 服务器的 HTTP 请求处理器。

    - WebSocket 升级请求: 返回 None，交由 websockets 框架处理
    - GET /  →  重定向到 vnc_lite.html（有 noVNC 时）或显示引导页
    - GET /static/* → 托管 noVNC 静态文件
    """
    from websockets.http11 import Response
    from websockets.datastructures import Headers

    ips = _get_local_ips()
    lan_ip = ips[0] if ips else "your-lan-ip"
    pw_hint = password if password else "(无密码)"

    def _resp(status: int, reason: str, content_type: str, body: bytes) -> Response:
        headers = Headers(**{
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "Connection": "close",
            "Cache-Control": "no-cache",
        })
        return Response(status_code=status, reason_phrase=reason, headers=headers, body=body)

    def _redirect(location: str) -> Response:
        body = f'<a href="{location}">Redirect</a>'.encode()
        headers = Headers(**{
            "Location": location,
            "Content-Type": "text/html",
            "Content-Length": str(len(body)),
            "Connection": "close",
        })
        return Response(status_code=302, reason_phrase="Found", headers=headers, body=body)

    def handler(connection, request):
        # WebSocket 升级: 交由框架处理
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return None

        raw_path = request.path if hasattr(request, "path") else "/"
        parsed = urlparse(raw_path)
        path = parsed.path.rstrip("/") or "/"

        # ── GET /  →  跳转到 vnc_lite.html 或显示降级页 ──────────────
        if path == "/":
            if novnc_dir:
                params = urlencode({
                    "host": lan_ip,
                    "port": ws_port,
                    "encrypt": "0",
                    "autoconnect": "1",
                    "password": password or "",
                    "resize": "scale",
                })
                return _redirect(f"/novnc/vnc_lite.html?{params}")
            else:
                script_dir = Path(__file__).parent
                hint = str(script_dir.parent / "noVNC")
                body = _FALLBACK_HTML.format(
                    ws_port=ws_port,
                    tcp_port=tcp_port,
                    pw_hint=pw_hint,
                    novnc_hint=hint,
                ).encode("utf-8")
                return _resp(200, "OK", "text/html; charset=utf-8", body)

        # ── GET /novnc/* → 托管 noVNC 静态文件 ───────────────────────
        if path.startswith("/novnc/") and novnc_dir:
            rel = path[len("/novnc/"):]
            # 防路径穿越
            try:
                target = (novnc_dir / rel).resolve()
                target.relative_to(novnc_dir.resolve())
            except (ValueError, Exception):
                return _resp(403, "Forbidden", "text/plain", b"Forbidden")

            if target.is_file():
                suffix = target.suffix.lower()
                mime = _EXTRA_MIME.get(suffix) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                try:
                    body = target.read_bytes()
                    return _resp(200, "OK", mime, body)
                except OSError:
                    return _resp(500, "Error", "text/plain", b"Read error")
            else:
                return _resp(404, "Not Found", "text/plain", b"Not Found")

        return _resp(404, "Not Found", "text/plain", b"Not Found")

    return handler


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  RFBDualServer — 双协议主服务器                                          ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class RFBDualServer:
    """
    同时在 WebSocket 端口 和 TCP 端口 提供 RFB 服务。

    两个端口共享同一个 FramebufferHub，所有客户端看到相同的画面流。
    WebSocket 端口同时托管 noVNC 静态文件，浏览器开箱即用。
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        ws_port: int = 5900,
        tcp_port: int = 5901,
        password: Optional[str] = None,
        width: int = 1024,
        height: int = 768,
        screen_mode: bool = False,
        scale: Optional[float] = None,
        forward_input: bool = True,
        enable_ws: bool = True,
        enable_tcp: bool = True,
        novnc_path: Optional[str] = None,
    ):
        self.host = host
        self.ws_port = ws_port
        self.tcp_port = tcp_port
        self.password = password
        self.enable_ws = enable_ws
        self.enable_tcp = enable_tcp
        self._novnc_dir = _find_novnc(novnc_path)

        if screen_mode:
            fb = ScreenFramebuffer(scale=scale, forward_input=forward_input)
        else:
            fb = TestFramebuffer(width, height)

        self._hub = FramebufferHub(fb)
        self._active_clients = 0

    def _client_enter(self, addr: str, proto: str):
        self._active_clients += 1
        logger.info(f"[{proto}] 客户端连接: {addr} (总计: {self._active_clients})")

    def _client_leave(self, addr: str, proto: str):
        self._active_clients -= 1
        logger.info(f"[{proto}] 客户端断开: {addr} (剩余: {self._active_clients})")

    # ── WebSocket 处理 ────────────────────────────────────────────────

    async def _handle_ws_client(self, websocket):
        transport = WebSocketTransport(websocket)
        addr = transport.remote_address
        self._client_enter(addr, "WS")
        try:
            session = RFBSession(transport, self._hub, self.password)
            await session.run()
        finally:
            self._client_leave(addr, "WS")

    # ── TCP 处理 ──────────────────────────────────────────────────────

    async def _handle_tcp_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        transport = TcpTransport(reader, writer)
        addr = transport.remote_address
        self._client_enter(addr, "TCP")
        try:
            session = RFBSession(transport, self._hub, self.password)
            await session.run()
        finally:
            transport.close()
            self._client_leave(addr, "TCP")

    # ── 启动 ──────────────────────────────────────────────────────────

    def run(self):
        """启动服务器（阻塞直到 Ctrl+C）。"""
        if self.enable_ws and not HAS_WEBSOCKETS:
            logger.error("需要 websockets 库: pip install websockets")
            sys.exit(1)
        asyncio.run(self._async_main())

    async def _async_main(self):
        self._hub.setup()
        self._print_banner()

        capture_task = asyncio.create_task(self._hub.run_capture_loop())
        servers = []

        try:
            if self.enable_tcp:
                tcp_server = await asyncio.start_server(
                    self._handle_tcp_client,
                    self.host,
                    self.tcp_port,
                )
                servers.append(tcp_server)
                logger.info(f"TCP  服务器已启动: tcp://{self.host}:{self.tcp_port}/")

            if self.enable_ws:
                ws_server = await websockets.serve(
                    self._handle_ws_client,
                    self.host,
                    self.ws_port,
                    process_request=_make_http_handler(
                        self.ws_port, self.tcp_port, self.password,
                        self._novnc_dir,
                    ),
                    max_size=None,
                    ping_interval=20,
                    ping_timeout=60,
                )
                servers.append(ws_server)
                logger.info(f"WebSocket 服务器已启动: ws://{self.host}:{self.ws_port}/")

            await asyncio.Future()  # 永久运行

        except asyncio.CancelledError:
            pass
        finally:
            self._hub.stop()
            capture_task.cancel()
            for srv in servers:
                srv.close()
            try:
                await capture_task
            except asyncio.CancelledError:
                pass
            logger.info("服务器已停止")

    def _print_banner(self):
        fb = self._hub.fb
        ips = _get_local_ips()
        lan_ip = ips[0] if ips else "<your-lan-ip>"
        is_screen = isinstance(fb, ScreenFramebuffer)

        print()
        print("=" * 65)
        print("  RFB 双协议服务器 — WebSocket (noVNC) + TCP (dart_rfb)")
        print("=" * 65)
        print(f"  模式:       {'屏幕共享' if is_screen else '测试画面'}")
        print(f"  分辨率:     {fb.width} x {fb.height}")
        print(f"  像素格式:   BGRA8888 (32bpp)")
        print(f"  认证:       {'VNC Password' if self.password else 'None (无密码)'}")
        print(f"  目标帧率:   {TARGET_FPS} fps")
        print("-" * 65)

        if self.enable_ws:
            novnc_status = f"✅ {self._novnc_dir}" if self._novnc_dir else "⚠ 未找到 noVNC 目录"
            print(f"  [noVNC 浏览器]  WebSocket 端口: {self.ws_port}")
            print(f"  noVNC 路径:  {novnc_status}")
            print()
            if self._novnc_dir:
                print(f"  ★ 直接在浏览器打开:")
                print(f"    http://127.0.0.1:{self.ws_port}/")
                print(f"    http://{lan_ip}:{self.ws_port}/  (局域网)")
            else:
                print(f"    引导页: http://127.0.0.1:{self.ws_port}/")
                print(f"    克隆 noVNC 后重启可自动托管:")
                print(f"    git clone https://github.com/novnc/noVNC.git ../noVNC")
            print()

        if self.enable_tcp:
            print(f"  [Flutter dart_rfb]  TCP 端口: {self.tcp_port}")
            print(f"    Host: 127.0.0.1  (真机/模拟器: {lan_ip})")
            print(f"    Port: {self.tcp_port}")
            print(f"    Password: {self.password if self.password else '(留空)'}")
            print()

        if is_screen:
            print("  ⚠ 屏幕录制权限: 系统设置 → 隐私与安全性 → 屏幕录制")
        print("=" * 65)
        print()


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  Main Entry Point                                                      ║
# ╚═════════════════════════════════════════════════════════════════════════╝


def main():
    global TARGET_FPS, FRAME_INTERVAL

    parser = argparse.ArgumentParser(
        description="RFB 双协议服务器 — WebSocket (noVNC) + TCP (dart_rfb)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
示例:
  %(prog)s --screen                  共享 Mac 屏幕 (双端口: WS:5900 TCP:5901)
  %(prog)s --screen --password abc   密码认证
  %(prog)s --screen --scale 0.5      缩放 50%%
  %(prog)s --screen --no-input       仅查看, 不转发鼠标
  %(prog)s --ws-port 5900 --tcp-port 5901
  %(prog)s --no-ws                   仅 TCP (供 dart_rfb)
  %(prog)s --no-tcp                  仅 WebSocket (供 noVNC)

Flutter 客户端 (dart_rfb) 连接:
  Host: 127.0.0.1  Port: 5901  Password: (与 --password 一致)

noVNC 浏览器连接:
  git clone https://github.com/novnc/noVNC.git
  open "noVNC/vnc_lite.html?host=127.0.0.1&port=5900&encrypt=0"
""",
    )
    parser.add_argument("--screen", action="store_true", help="屏幕共享模式")
    parser.add_argument("--scale", type=float, default=None, help="屏幕缩放比例")
    parser.add_argument("--no-input", action="store_true", help="禁用鼠标转发")
    parser.add_argument("--host", default="0.0.0.0", help="监听地址")
    parser.add_argument("--ws-port", type=int, default=5900, help="WebSocket 端口 (默认: 5900)")
    parser.add_argument("--tcp-port", type=int, default=5901, help="TCP 端口 (默认: 5901)")
    parser.add_argument("--password", default=None, help="VNC 认证密码")
    parser.add_argument("--width", type=int, default=1024, help="测试画面宽度")
    parser.add_argument("--height", type=int, default=768, help="测试画面高度")
    parser.add_argument("--fps", type=int, default=TARGET_FPS, help=f"目标帧率 (默认: {TARGET_FPS})")
    parser.add_argument("--no-ws", action="store_true", help="禁用 WebSocket 端口")
    parser.add_argument("--no-tcp", action="store_true", help="禁用 TCP 端口")
    parser.add_argument(
        "--novnc-path", default=None,
        help="noVNC 目录路径 (默认自动查找 ../noVNC 或 ./noVNC)",
    )

    args = parser.parse_args()

    TARGET_FPS = max(1, min(60, args.fps))
    FRAME_INTERVAL = 1.0 / TARGET_FPS

    server = RFBDualServer(
        host=args.host,
        ws_port=args.ws_port,
        tcp_port=args.tcp_port,
        password=args.password,
        width=args.width,
        height=args.height,
        screen_mode=args.screen,
        scale=args.scale,
        forward_input=not args.no_input,
        enable_ws=not args.no_ws,
        enable_tcp=not args.no_tcp,
        novnc_path=args.novnc_path,
    )

    try:
        server.run()
    except KeyboardInterrupt:
        print()
        logger.info("正在关闭服务器...")


if __name__ == "__main__":
    main()
