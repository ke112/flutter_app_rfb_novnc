# RFB WebSocket Server — noVNC 兼容

在 `server_rfb` 的基础上升级为 **WebSocket** 传输层，完整支持 [noVNC](https://github.com/novnc/noVNC) 浏览器客户端，并引入**共享数据流**架构，多个浏览器客户端同时查看相同画面。

## 与 server_rfb 的对比

| 特性         | server_rfb (原版) | rfb_ws_server (本版)          |
| ------------ | ----------------- | ----------------------------- |
| 传输层       | TCP Socket        | **WebSocket**                 |
| 客户端支持   | VNC 客户端        | **noVNC 浏览器 + VNC 客户端** |
| 多客户端共享 | 各自独立          | **共享帧缓冲区数据流**        |
| 并发模型     | 多线程            | **asyncio 单线程**            |
| 帧率控制     | 按需渲染          | **固定帧率后台循环**          |
| 协议         | RFB 3.8 / TCP     | **RFB 3.8 / WebSocket**       |
| 屏幕共享     | ✅                | ✅                            |
| 测试画面     | ✅                | ✅                            |
| VNC 密码认证 | ✅                | ✅                            |
| 鼠标转发     | ✅ (macOS Quartz) | ✅ (macOS Quartz)             |

## 快速开始

### 1. 安装依赖

```bash
cd server
pip3 install -r requirements.txt

# macOS 鼠标转发 (可选):
pip3 install pyobjc-framework-Quartz
```

### 2. 启动服务器

```bash
# 测试画面模式
python3 rfb_ws_server.py

# 共享 Mac 桌面
python3 rfb_ws_server.py --screen

# 缩放 50% (减少带宽)
python3 rfb_ws_server.py --screen --scale 0.5

# 仅查看 (不转发鼠标)
python3 rfb_ws_server.py --screen --no-input

# 密码认证
python3 rfb_ws_server.py --screen --password abc

# 指定端口
python3 rfb_ws_server.py --port 5901

# 自定义帧率 (默认 30fps)
python3 rfb_ws_server.py --fps 15


cd /Users/kl/Desktop/flutter_app_rfb_novnc/server
python3 rfb_ws_server.py --screen --password abc --ws-port 5902 --tcp-port 5901

```

### 3. 用 noVNC 连接

```bash
# 克隆 noVNC
git clone https://github.com/novnc/noVNC.git

# 打开浏览器
open "noVNC/vnc_lite.html?host=127.0.0.1&port=5900&encrypt=0"
```

或直接在浏览器地址栏输入：

```
http://127.0.0.1:5900/
```

(服务器内置引导页，显示连接说明)

## 架构说明

```
┌─────────────────────────────────────────────────────────────┐
│                    RFB WebSocket Server                     │
│                                                             │
│  ┌──────────────────┐     ┌──────────────────────────────┐ │
│  │  FramebufferHub  │     │    WebSocket Server          │ │
│  │                  │     │                              │ │
│  │  后台帧捕获循环   │────▶│  Client 1: RFBWebSocketSession│ │
│  │  (asyncio Task)  │     │  Client 2: RFBWebSocketSession│ │
│  │                  │     │  Client N: RFBWebSocketSession│ │
│  │  TestFramebuffer │     │                              │ │
│  │  或              │     │  共享同一个 FramebufferHub   │ │
│  │  ScreenFramebuffer│    └──────────────────────────────┘ │
│  └──────────────────┘                                       │
│         │                           │                       │
│    asyncio.Condition            websockets                  │
│    (广播新帧通知)                (binary frames)            │
└─────────────────────────────────────────────────────────────┘
         ▲                           │
   屏幕捕获/生成                  浏览器 noVNC
   (run_in_executor)              ws://host:port/
```

**共享数据流工作原理**：

1. `FramebufferHub` 后台任务以目标帧率循环渲染帧
2. 每帧就绪后通过 `asyncio.Condition` 广播通知
3. 每个客户端的 `RFBWebSocketSession` 收到通知后读取帧数据
4. 所有客户端在同一帧数据上同步，零冗余计算

## 命令行参数

| 参数         | 默认值    | 说明                           |
| ------------ | --------- | ------------------------------ |
| `--screen`   | (关闭)    | 启用屏幕共享模式 (需要 mss)    |
| `--scale`    | 自动      | 屏幕缩放比例 (Retina 自动适配) |
| `--no-input` | (关闭)    | 禁用鼠标转发                   |
| `--host`     | `0.0.0.0` | 监听地址                       |
| `--port`     | `5900`    | 监听端口                       |
| `--password` | (无)      | VNC 认证密码                   |
| `--width`    | `1024`    | 测试画面宽度                   |
| `--height`   | `768`     | 测试画面高度                   |
| `--fps`      | `30`      | 目标帧率 (1-60)                |

## 注意事项

- **屏幕录制权限**: 屏幕共享模式需在系统设置 → 隐私与安全性 → 屏幕录制中授权
- **辅助功能权限**: 鼠标转发需要在辅助功能中授权终端/Python
- **端口冲突**: 端口 5900 可能与 macOS 内置 VNC 冲突，建议使用 `--port 5901`
- **带宽**: Raw 编码数据量大，局域网使用效果最佳；`--scale 0.5` 可有效减少带宽
- **websockify 对比**: 本服务器直接实现 WebSocket RFB，无需 websockify 中间代理
