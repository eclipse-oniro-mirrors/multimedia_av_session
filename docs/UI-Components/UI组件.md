# UI 组件

## 范围

本文档定义播控框架的 UI 组件：投播设备选择器（AVCastPicker）、通话输入设备投播选择器（AVInputCastPicker）和音量面板（AVVolumePanel）。投播路由与控制见[音视频投播.md](../AV-BroadCast/音视频投播.md)。

## AVCastPicker

投播设备选择器，用于展示可投播设备列表并启动投播。

| 属性 | 说明 |
| --- | --- |
| 功能 | 展示可投播设备列表、设备选择、启动投播 |
| 实现语言 | ArkTS（ets/js）+ C++ |
| 连接方式 | UIExtension 连接播控中心 |
| 车机变体 | `avpicker_car` |
| 静态变体 | `avpicker_static/` |

- 组件通过 UIExtension 连接到播控系统服务，获取设备列表和投播状态。
- 用户选择设备后，组件调用 AVRouter 启动投播。
- 支持设备列表展示、全屋音乐分区控制和模式切换。

## AVInputCastPicker

通话输入设备投播选择器，用于通话场景的输入设备选择。

| 属性 | 说明 |
| --- | --- |
| 功能 | 通话输入设备投播选择 |
| 实现语言 | ArkTS + C++ |
| 连接方式 | UIExtension 连接播控中心 |
| 静态变体 | `avinputcastpicker_static/` |

- 组件专门用于通话场景，与 AVCastPicker 区分。
- 支持通话输入设备的发现和选择。

## AVVolumePanel

音量面板组件，用于音量调节展示。

| 属性 | 说明 |
| --- | --- |
| 功能 | 音量面板展示与调节 |
| 实现语言 | ArkTS + C++ |
| 连接方式 | UIExtension 连接播控中心 |
| 手表变体 | `avvolumepanel_watch` |
| 静态变体 | `avvolumepanel_static/` |

- 组件通过 UIExtension 连接到播控系统服务，获取音量状态。
- 支持音量调节和静音切换。

## UIExtension 连接机制

UI 组件通过 UIExtensionAbility 连接播控中心服务：

1. 组件启动时创建 UIExtension 连接。
2. 通过连接获取设备列表、投播状态和音量信息。
3. 用户操作通过连接转发到播控服务。
4. 组件销毁时断开连接。

## 约束与常见误区

- UI 组件通过 UIExtension 连接播控中心，不可直接访问服务端内部对象。
- 组件变体（车机、手表）需对应功能开关启用（如 `av_session_enable_multi_user_audio_zone_feature`）。
- 静态变体用于不支持动态加载的场景，功能与主变体一致。
- 组件销毁时必须断开 UIExtension 连接，避免悬空回调。
- `AVCastPicker` 不存在时返回 `ERR_CODE_PICKER_NOT_EXIST`（6600112，`@since 26.1`）。

## 安全与隐私

- 设备列表展示不得泄露无关应用的设备信息。
- 用户选择行为属用户隐私，不得记录到日志。
- UIExtension 连接需校验调用方身份。

## 源码入口

```text
avpicker/                                                              # AVCastPicker 投播设备选择器
avpicker/ets/                                                          # ArkTS 实现
avpicker/cpp/                                                          # C++ 实现
avpicker/js/                                                           # JS 实现
avpicker_car/                                                          # 车机变体
avpicker_static/                                                       # 静态库变体

avinputcastpicker/                                                     # AVInputCastPicker 通话输入设备选择器
avinputcastpicker_static/                                             # 静态库变体

avvolumepanel/                                                         # AVVolumePanel 音量面板
avvolumepanel_static/                                                  # 静态库变体
avvolumepanel_watch/                                                   # 手表变体

frameworks/js/napi/session/                                            # NapiAVCastPickerHelper 绑定
interfaces/inner_api/native/session/include/avsession_info.h           # AVCastPickerOptions 相关定义
interfaces/kits/c/native_avsession.h                                   # C Kit Picker 接口
```
