#!/usr/bin/env python3
"""
RFB (VNC) WebSocket Server — noVNC 兼容服务器

实现 RFB Protocol 3.8 (RFC 6143) over WebSocket，支持：
  - noVNC 浏览器客户端 (WebSocket Binary)
  - 屏幕共享模式: 捕获并共享 Mac 真实桌面 + 鼠标转发
  - 测试画面模式: 彩色渐变 + RGB 色块 + 动画圆圈
  - 共享数据流: 多个 noVNC 客户端同步查看相同画面
  - Security: None / VNC Authentication
  - Encoding: Raw (BGRA8888, 32bpp)

用法:
  python3 rfb_ws_server.py                          # 测试画面
  python3 rfb_ws_server.py --screen                 # 共享 Mac 屏幕
  python3 rfb_ws_server.py --screen --scale 0.5     # 缩放 50%
  python3 rfb_ws_server.py --screen --no-input      # 仅查看
  python3 rfb_ws_server.py --screen --password abc  # 密码认证
  python3 rfb_ws_server.py --port 5900              # 自定义端口

noVNC 浏览器连接:
  打开 novnc/vnc_lite.html?host=127.0.0.1&port=5900&encrypt=0
  或访问 http://127.0.0.1:5900/ (内置 noVNC 加载页)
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
from pathlib import Path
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
logger = logging.getLogger("RFB-WS-Server")

# ---------------------------------------------------------------------------
# RFB Protocol Constants
# ---------------------------------------------------------------------------
RFB_VERSION = b"RFB 003.008\n"

SECURITY_NONE = 1
SECURITY_VNC_AUTH = 2

# Client → Server
MSG_SET_PIXEL_FORMAT = 0
MSG_SET_ENCODINGS = 2
MSG_FB_UPDATE_REQUEST = 3
MSG_KEY_EVENT = 4
MSG_POINTER_EVENT = 5
MSG_CLIENT_CUT_TEXT = 6

# Server → Client
MSG_FB_UPDATE = 0

ENC_RAW = 0

# 目标帧率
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
# ║  StreamBuffer — WebSocket 消息流缓冲器                                   ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class StreamBuffer:
    """
    将 WebSocket 的帧式消息聚合为连续字节流，
    使 RFB 协议解析代码可以像读取 TCP 流一样工作。
    """

    def __init__(self, websocket):
        self._ws = websocket
        self._buf = bytearray()

    async def read(self, count: int) -> bytes:
        """精确读取 count 字节（异步）。"""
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


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  TestFramebuffer — 动态测试画面                                          ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class TestFramebuffer:
    """
    生成用于测试的动态帧缓冲区。

    特性:
      - 彩色渐变背景 + 白色网格线
      - RGB 色块 (验证颜色通道)
      - 中心十字线 (参考定位)
      - 红色光标跟踪 (验证指针事件)
      - 黄色点击标记 (3 秒渐隐)
      - 中心动画圆圈 (验证帧刷新)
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
            ([0, 0, 255, 255], "RED"),
            ([0, 255, 0, 255], "GREEN"),
            ([255, 0, 0, 255], "BLUE"),
            ([0, 255, 255, 255], "YELLOW"),
            ([255, 255, 255, 255], "WHITE"),
            ([128, 128, 128, 255], "GRAY"),
        ]
        for i, (color, _) in enumerate(test_colors):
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
        """渲染当前帧（线程安全）。"""
        with self._lock:
            np.copyto(self._buffer, self._background)
            t = time.time()
            w, h = self.width, self.height
            cx, cy = w // 2, h // 2

            # 动画圆圈
            radius = 60 + int(25 * math.sin(t * 1.5))
            y_idx = np.arange(max(0, cy - 100), min(h, cy + 100)).reshape(-1, 1)
            x_idx = np.arange(max(0, cx - 100), min(w, cx + 100)).reshape(1, -1)
            dist = np.sqrt((x_idx - cx) ** 2 + (y_idx - cy) ** 2)
            ring_mask = np.abs(dist - radius) < 3
            ring_r = int(127 + 127 * math.sin(t))
            ring_g = int(127 + 127 * math.sin(t + 2.09))
            ring_b = int(127 + 127 * math.sin(t + 4.18))
            ys = max(0, cy - 100)
            xs = max(0, cx - 100)
            self._buffer[ys : ys + ring_mask.shape[0], xs : xs + ring_mask.shape[1]][
                ring_mask
            ] = [ring_b, ring_g, ring_r, 255]

            # 点击标记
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

            # 光标十字线（红色）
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
        self.click_markers: list[tuple[int, int, float]] = []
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

    def _do_forward_mouse(
        self, x: int, y: int, button_down: bool, prev_down: bool
    ):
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
    管理共享帧缓冲区，支持多客户端同步广播。

    工作原理:
      - 后台异步任务以固定帧率 (TARGET_FPS) 渲染新帧
      - 每次新帧就绪后通过 asyncio.Condition 通知所有等待的客户端
      - 客户端等待通知后读取当前帧数据并发送给浏览器
    """

    def __init__(self, framebuffer):
        self.fb = framebuffer
        self._condition: Optional[asyncio.Condition] = None
        self._frame_serial = 0
        self._running = False

    def setup(self):
        """在 asyncio 事件循环启动后调用，初始化同步原语。"""
        self._condition = asyncio.Condition()

    async def run_capture_loop(self):
        """后台帧捕获循环（异步任务）。"""
        self._running = True
        logger.info(f"帧捕获循环已启动 (目标帧率: {TARGET_FPS} fps)")
        loop = asyncio.get_event_loop()

        while self._running:
            t_start = loop.time()

            # 在线程池中执行 CPU 密集型渲染（不阻塞事件循环）
            await loop.run_in_executor(None, self.fb.render_frame)

            async with self._condition:
                self._frame_serial += 1
                self._condition.notify_all()

            elapsed = loop.time() - t_start
            sleep_time = max(0, FRAME_INTERVAL - elapsed)
            await asyncio.sleep(sleep_time)

    async def wait_for_next_frame(self, last_serial: int) -> int:
        """等待比 last_serial 更新的帧，返回新的 serial。"""
        async with self._condition:
            while self._frame_serial <= last_serial:
                await self._condition.wait()
            return self._frame_serial

    def stop(self):
        self._running = False


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  RFBWebSocketSession — 单客户端 RFB/WebSocket 会话                       ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class RFBWebSocketSession:
    """处理一个 noVNC WebSocket 客户端的完整 RFB 会话。"""

    def __init__(
        self,
        websocket,
        hub: FramebufferHub,
        password: Optional[str] = None,
    ):
        self._ws = websocket
        self._hub = hub
        self._fb = hub.fb
        self._password = password
        self._stream = StreamBuffer(websocket)
        self._supported_encodings: list[int] = [ENC_RAW]
        self._pending_update_request: Optional[tuple] = None
        self._update_lock = asyncio.Lock()

    async def run(self):
        """主入口：握手 → 消息循环。"""
        addr = self._ws.remote_address
        logger.info(f"客户端连接: {addr}")
        try:
            await self._handshake()
            logger.info(f"握手完成: {addr}")
            await self._message_loop()
        except ConnectionError as e:
            logger.info(f"客户端 {addr} 断开: {e}")
        except ConnectionClosed:
            logger.info(f"客户端 {addr} WebSocket 关闭")
        except Exception as e:
            logger.error(f"处理客户端 {addr} 异常: {e}", exc_info=True)
        finally:
            logger.info(f"客户端 {addr} 会话结束")

    # ── RFB 握手 ──────────────────────────────────────────────────────

    async def _handshake(self):
        # 1) 版本协商
        await self._ws.send(RFB_VERSION)
        client_ver = await self._stream.read(12)
        logger.info(f"客户端版本: {client_ver.decode('ascii', errors='replace').strip()}")

        # 2) 安全认证
        if self._password:
            await self._security_with_password()
        else:
            await self._security_none()

        # 3) ClientInit
        shared_flag = struct.unpack("!B", await self._stream.read(1))[0]
        logger.info(f"ClientInit shared={shared_flag}")

        # 4) ServerInit
        await self._send_server_init()

    async def _security_none(self):
        await self._ws.send(struct.pack("!BB", 1, SECURITY_NONE))
        chosen = struct.unpack("!B", await self._stream.read(1))[0]
        logger.info(f"客户端选择安全类型: {chosen}")
        await self._ws.send(struct.pack("!I", 0))  # SecurityResult OK

    async def _security_with_password(self):
        if not HAS_DES:
            raise RuntimeError("需要 pyDes。请运行: pip install pyDes")

        await self._ws.send(struct.pack("!BB", 1, SECURITY_VNC_AUTH))
        chosen = struct.unpack("!B", await self._stream.read(1))[0]
        logger.info(f"客户端选择安全类型: {chosen}")

        if chosen != SECURITY_VNC_AUTH:
            await self._ws.send(struct.pack("!I", 1))
            raise ConnectionError(f"不支持的安全类型: {chosen}")

        challenge = os.urandom(16)
        await self._ws.send(challenge)
        response = await self._stream.read(16)
        expected = vnc_des_encrypt(self._password, challenge)

        if response == expected:
            await self._ws.send(struct.pack("!I", 0))
            logger.info("VNC 认证成功")
        else:
            await self._ws.send(struct.pack("!I", 1))
            reason = b"Authentication failed"
            await self._ws.send(struct.pack("!I", len(reason)) + reason)
            raise ConnectionError("VNC 认证失败: 密码错误")

    async def _send_server_init(self):
        w, h = self._fb.width, self._fb.height
        # 像素格式: BGRA8888 (32bpp, little-endian, true-color)
        pixel_format = struct.pack(
            "!BBBBHHHBBBxxx",
            32,   # bits-per-pixel
            24,   # depth
            0,    # big-endian-flag (little-endian)
            1,    # true-colour-flag
            255,  # red-max
            255,  # green-max
            255,  # blue-max
            16,   # red-shift
            8,    # green-shift
            0,    # blue-shift
        )
        name = b"noVNC RFB WebSocket Server"
        msg = struct.pack("!HH", w, h) + pixel_format + struct.pack("!I", len(name)) + name
        await self._ws.send(msg)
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
            type_byte = await self._stream.read(1)
            msg_type = struct.unpack("!B", type_byte)[0]
            handler = handlers.get(msg_type)
            if handler:
                await handler()
            else:
                logger.warning(f"未知消息类型: {msg_type}")
                break

    # ── 消息处理 ──────────────────────────────────────────────────────

    async def _on_set_pixel_format(self):
        data = await self._stream.read(19)
        pf = struct.unpack_from("!BBBBHHHBBBxxx", data, 3)
        logger.info(
            f"SetPixelFormat: bpp={pf[0]} depth={pf[1]} "
            f"big-endian={pf[2]} true-color={pf[3]}"
        )

    async def _on_set_encodings(self):
        data = await self._stream.read(3)
        count = struct.unpack_from("!xH", data)[0]
        enc_data = await self._stream.read(count * 4)
        encodings = [
            struct.unpack_from("!i", enc_data, i * 4)[0] for i in range(count)
        ]
        self._supported_encodings = encodings
        logger.info(f"SetEncodings: {encodings}")

    async def _on_fb_update_request(self):
        """
        收到 FramebufferUpdateRequest 后：
          - 等待共享帧缓冲区的下一帧（非增量请求）或立即响应（增量请求）
          - 返回 Raw 编码的矩形像素数据
        """
        data = await self._stream.read(9)
        incremental, x, y, w, h = struct.unpack("!BHHHH", data)

        x = min(x, self._fb.width)
        y = min(y, self._fb.height)
        w = min(w, self._fb.width - x)
        h = min(h, self._fb.height - y)

        if w == 0 or h == 0:
            return

        # 非增量请求（首次）: 等待最新帧
        # 增量请求: 等待新帧再响应（驱动帧率）
        current_serial = self._hub._frame_serial
        await self._hub.wait_for_next_frame(current_serial)

        pixel_data = self._fb.get_rectangle(x, y, w, h)
        header = struct.pack("!BxH", MSG_FB_UPDATE, 1)
        rect_header = struct.pack("!HHHHi", x, y, w, h, ENC_RAW)

        async with self._update_lock:
            await self._ws.send(header + rect_header + pixel_data)

    async def _on_key_event(self):
        data = await self._stream.read(7)
        down_flag, key = struct.unpack("!BxxI", data)
        logger.debug(f"KeyEvent: key={key:#x} down={down_flag}")

    async def _on_pointer_event(self):
        data = await self._stream.read(5)
        button_mask, x, y = struct.unpack("!BHH", data)
        button1_down = bool(button_mask & 1)
        # 指针事件转发到 framebuffer（线程安全）
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None, self._fb.update_cursor, x, y, button1_down
        )
        logger.debug(f"PointerEvent: ({x},{y}) buttons={button_mask:#04x}")

    async def _on_client_cut_text(self):
        data = await self._stream.read(7)
        length = struct.unpack("!xxxI", data)[0]
        text_data = await self._stream.read(length)
        logger.info(
            f"ClientCutText: {text_data.decode('latin-1', errors='replace')}"
        )


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  HTTP 请求处理 — 内置 noVNC 引导页                                        ║
# ╚═════════════════════════════════════════════════════════════════════════╝

NOVNC_INDEX_HTML = """\
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>noVNC — RFB WebSocket 服务器</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #1a1a2e; color: #e0e0e0; min-height: 100vh;
      display: flex; flex-direction: column; align-items: center;
      justify-content: center; padding: 24px;
    }}
    .card {{
      background: #16213e; border-radius: 16px; padding: 40px;
      max-width: 600px; width: 100%; box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    }}
    h1 {{ font-size: 1.8rem; color: #4fc3f7; margin-bottom: 8px; }}
    .badge {{
      display: inline-block; background: #0d7377; color: #fff;
      border-radius: 4px; padding: 2px 10px; font-size: 0.8rem;
      margin-bottom: 24px;
    }}
    p {{ line-height: 1.7; color: #b0bec5; margin-bottom: 16px; }}
    .step {{ margin-bottom: 20px; }}
    .step-num {{
      display: inline-flex; align-items: center; justify-content: center;
      width: 28px; height: 28px; border-radius: 50%;
      background: #4fc3f7; color: #1a1a2e; font-weight: bold;
      margin-right: 10px; flex-shrink: 0;
    }}
    .step-content {{ display: flex; align-items: flex-start; }}
    code {{
      background: #0d1117; color: #79c0ff; padding: 12px 16px;
      border-radius: 8px; display: block; margin: 8px 0 0 38px;
      font-size: 0.9rem; word-break: break-all; border: 1px solid #30363d;
    }}
    .link-btn {{
      display: inline-block; margin-top: 8px;
      background: #4fc3f7; color: #1a1a2e; padding: 10px 24px;
      border-radius: 8px; text-decoration: none; font-weight: 600;
      transition: background 0.2s;
    }}
    .link-btn:hover {{ background: #81d4fa; }}
    .status {{
      margin-top: 24px; padding: 12px 16px; border-radius: 8px;
      background: #0d3321; border: 1px solid #1b5e20; color: #a5d6a7;
      font-size: 0.9rem;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>RFB WebSocket 服务器</h1>
    <span class="badge">noVNC 兼容 · 端口 {port}</span>
    <p>服务器已启动，等待 noVNC 客户端连接。</p>

    <div class="step">
      <div class="step-content">
        <span class="step-num">1</span>
        <div>
          <strong>下载 noVNC</strong><br>
          <code>git clone https://github.com/novnc/noVNC.git</code>
        </div>
      </div>
    </div>

    <div class="step">
      <div class="step-content">
        <span class="step-num">2</span>
        <div>
          <strong>打开 noVNC 连接此服务器</strong>
          <code>open noVNC/vnc_lite.html?host=127.0.0.1&amp;port={port}&amp;encrypt=0</code>
          <a class="link-btn" href="javascript:void(0)"
             onclick="openNoVNC()">自动跳转 (需本地 noVNC)</a>
        </div>
      </div>
    </div>

    <div class="step">
      <div class="step-content">
        <span class="step-num">3</span>
        <div>
          <strong>局域网其他设备</strong>
          <code>{lan_url}</code>
        </div>
      </div>
    </div>

    <div class="status">
      ✅ WebSocket RFB 端点: <strong>ws://127.0.0.1:{port}/</strong>
    </div>
  </div>
  <script>
    function openNoVNC() {{
      window.location.href =
        '../noVNC/vnc_lite.html?host=127.0.0.1&port={port}&encrypt=0';
    }}
  </script>
</body>
</html>
"""


def http_health_handler(connection, request):
    """
    为普通 HTTP GET 请求返回引导页。
    WebSocket 升级请求返回 None，交由 websockets 库处理。

    websockets v12+ API: (ServerConnection, Request) -> Response | None
    """
    # WebSocket 升级请求: 交由框架处理
    upgrade = request.headers.get("Upgrade", "")
    if upgrade.lower() == "websocket":
        return None

    # 普通 HTTP 请求: 返回引导页
    host = request.headers.get("Host", f"127.0.0.1:{5900}")
    port = host.split(":")[-1] if ":" in host else "5900"
    ips = _get_local_ips()
    lan_ip = ips[0] if ips else "your-lan-ip"
    lan_url = f"noVNC/vnc_lite.html?host={lan_ip}&port={port}&encrypt=0"

    body = NOVNC_INDEX_HTML.format(port=port, lan_url=lan_url).encode("utf-8")

    from websockets.http11 import Response
    from websockets.datastructures import Headers

    headers = Headers(
        **{
            "Content-Type": "text/html; charset=utf-8",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
    )
    return Response(
        status_code=200,
        reason_phrase="OK",
        headers=headers,
        body=body,
    )


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  RFBWebSocketServer — 主服务器                                           ║
# ╚═════════════════════════════════════════════════════════════════════════╝


class RFBWebSocketServer:
    """RFB over WebSocket 服务器 — 支持多客户端共享数据流。"""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 5900,
        password: Optional[str] = None,
        width: int = 1024,
        height: int = 768,
        screen_mode: bool = False,
        scale: Optional[float] = None,
        forward_input: bool = True,
    ):
        self.host = host
        self.port = port
        self.password = password

        if screen_mode:
            fb = ScreenFramebuffer(scale=scale, forward_input=forward_input)
        else:
            fb = TestFramebuffer(width, height)

        self._hub = FramebufferHub(fb)
        self._active_clients = 0

    async def _handle_client(self, websocket):
        """WebSocket 连接处理入口。"""
        self._active_clients += 1
        logger.info(f"当前连接客户端数: {self._active_clients}")
        try:
            session = RFBWebSocketSession(websocket, self._hub, self.password)
            await session.run()
        finally:
            self._active_clients -= 1
            logger.info(f"客户端断开，当前连接数: {self._active_clients}")

    def run(self):
        """启动服务器（阻塞直到 Ctrl+C）。"""
        if not HAS_WEBSOCKETS:
            logger.error(
                "需要 websockets 库。请运行: pip install websockets"
            )
            sys.exit(1)

        asyncio.run(self._async_main())

    async def _async_main(self):
        self._hub.setup()
        self._print_banner()

        # 后台帧捕获任务
        capture_task = asyncio.create_task(self._hub.run_capture_loop())

        try:
            async with websockets.serve(
                self._handle_client,
                self.host,
                self.port,
                process_request=http_health_handler,
                max_size=None,           # 不限制消息大小
                ping_interval=20,
                ping_timeout=60,
            ):
                logger.info(f"WebSocket 服务器已启动: ws://{self.host}:{self.port}/")
                await asyncio.Future()   # 永久运行
        except asyncio.CancelledError:
            pass
        finally:
            self._hub.stop()
            capture_task.cancel()
            try:
                await capture_task
            except asyncio.CancelledError:
                pass
            logger.info("服务器已停止")

    def _print_banner(self):
        fb = self._hub.fb
        ips = _get_local_ips()
        lan_ip = ips[0] if ips else "<your-lan-ip>"

        print()
        print("=" * 65)
        print("  RFB (VNC) WebSocket Server — noVNC 兼容")
        print("=" * 65)
        print(f"  模式:       {'屏幕共享' if isinstance(fb, ScreenFramebuffer) else '测试画面'}")
        print(f"  监听:       {self.host}:{self.port}")
        print(f"  分辨率:     {fb.width} x {fb.height}")
        print(f"  像素格式:   BGRA8888 (32bpp)")
        print(f"  认证:       {'VNC Password' if self.password else 'None (无密码)'}")
        print(f"  目标帧率:   {TARGET_FPS} fps")
        print("-" * 65)
        print("  noVNC 连接方式:")
        print()
        print(f"  1. 下载 noVNC:")
        print(f"     git clone https://github.com/novnc/noVNC.git")
        print()
        print(f"  2. 本机浏览器打开:")
        print(f"     noVNC/vnc_lite.html?host=127.0.0.1&port={self.port}&encrypt=0")
        print()
        print(f"  3. 局域网其他设备:")
        print(f"     noVNC/vnc_lite.html?host={lan_ip}&port={self.port}&encrypt=0")
        print()
        print(f"  4. WebSocket 端点 (直接连接):")
        print(f"     ws://127.0.0.1:{self.port}/")
        print()
        print(f"  5. 引导页 (浏览器查看说明):")
        print(f"     http://127.0.0.1:{self.port}/")
        print("=" * 65)
        print()


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  Main Entry Point                                                      ║
# ╚═════════════════════════════════════════════════════════════════════════╝


def main():
    global TARGET_FPS, FRAME_INTERVAL
    parser = argparse.ArgumentParser(
        description="RFB (VNC) WebSocket 服务器 — noVNC 兼容",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
示例:
  %(prog)s                           测试画面模式
  %(prog)s --screen                  共享 Mac 屏幕
  %(prog)s --screen --scale 0.5      缩放到 50%%
  %(prog)s --screen --no-input       仅查看, 不转发鼠标
  %(prog)s --screen --password abc   密码认证
  %(prog)s --port 5901               指定端口

noVNC 连接:
  git clone https://github.com/novnc/noVNC.git
  open "noVNC/vnc_lite.html?host=127.0.0.1&port=5900&encrypt=0"
""",
    )
    parser.add_argument(
        "--screen", action="store_true",
        help="屏幕共享模式 (需要 mss 库)",
    )
    parser.add_argument(
        "--scale", type=float, default=None,
        help="屏幕缩放比例, 如 0.5 = 50%% (默认: Retina 自动适配)",
    )
    parser.add_argument(
        "--no-input", action="store_true",
        help="禁用鼠标转发 (仅查看)",
    )
    parser.add_argument(
        "--host", default="0.0.0.0",
        help="监听地址 (默认: 0.0.0.0)",
    )
    parser.add_argument(
        "--port", type=int, default=5900,
        help="监听端口 (默认: 5900)",
    )
    parser.add_argument(
        "--password", default=None,
        help="VNC 认证密码",
    )
    parser.add_argument(
        "--width", type=int, default=1024,
        help="测试画面宽度 (默认: 1024)",
    )
    parser.add_argument(
        "--height", type=int, default=768,
        help="测试画面高度 (默认: 768)",
    )
    parser.add_argument(
        "--fps", type=int, default=TARGET_FPS,
        help=f"目标帧率 (默认: {TARGET_FPS})",
    )

    args = parser.parse_args()

    TARGET_FPS = max(1, min(60, args.fps))
    FRAME_INTERVAL = 1.0 / TARGET_FPS

    server = RFBWebSocketServer(
        host=args.host,
        port=args.port,
        password=args.password,
        width=args.width,
        height=args.height,
        screen_mode=args.screen,
        scale=args.scale,
        forward_input=not args.no_input,
    )

    try:
        server.run()
    except KeyboardInterrupt:
        print()
        logger.info("正在关闭服务器...")


if __name__ == "__main__":
    main()
