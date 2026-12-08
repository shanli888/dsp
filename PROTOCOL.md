# DSP-F68 BLE 协议（从 APK 逆向）

## GATT（读写特征值勿搞反）
- Service UUID: `0000ae30-0000-1000-8000-00805f9b34fb`
- **Write Characteristic: `0000ae01`** — APK `EmployService.a()` 用 `g.d.a().b(...,f2420e,...)`，`f2420e` 在 `g/b.java` 赋值为 ae01
- **Notify Characteristic: `0000ae02`** — APK `g/b.java` 用 `d.a().e(...,f2423h)` 注册通知回调，收到数据走 handler case2 解析上报
- 分包大小: 20 字节，每包间隔约 80ms
- ⚠️ 历史 bug：曾写成 Write=ae02/Notify=ae01，导致写命令发到通知特征值、设备无任何上报；已修正

## 帧结构（发送 cmd=179写 / 180读；接收 cmd=102上报）
```
A2 A2 A3 | cmd | h | i | type | addr1 | addr2 | j | k | len_lo | len_hi | payload... | xor | AA
  头3字节   4    5   6    7      8      9      10  11    12       13
```
- 总长 = len + 16
- xor = cmd(索引4) 逐字节 XOR frame[5 .. len+13]
- 结束字节固定 0xAA

## 接收帧（去掉 A2A2A3 头，从 cmd 开始，总长 len+12）
- f[0]=cmd, f[1]=h, f[2]=i, f[3]=type, f[4]=addr1, f[5]=addr2, f[6]=j, f[7]=k, f[8]=len_lo, f[9]=len_hi
- payload 从 f[10] 开始
- 校验位 f[len+10]，结束符 f[len+11]=0xAA
- xor = f[0] XOR ... XOR f[len+9]

## type=4 参数 addr 映射（payload 相对 f[10]）
- addr=144 (0x90): f709a=[0], f710b=[1], f711c=[2]+[3]<<8, f712d=[4], f713e=[5], f714f=[6], f715g=[7]
- addr=145 (0x91): f716h..A 共20字节，其中 [0..7] 为8路输出音量, [16..19] 为16bit×2
- addr=146 (0x92): B..I = [0..7] 8路输入源音量(0-100)
- addr=150 (0x96): J..Q = [0..7]
- addr=151 (0x97): R=[0],S=[1],T=[2],U=[3],V=[4]+[5]<<8+[6]<<16+[7]<<24
  - **V 是方案加密密码**（int32 小端，见 APK `k/c4.java`）：`V=0` 未加密；`V=6位密码整数` 已加密，
    原厂 App 读回 V 非 0 即提示"方案被加密"并要求解密；万能密码 `123321` 可清除。
  - 写入必须发满 **8 字节**。历史 bug：H5 曾只写前 4 字节且把密码区 [4][5] 误存为 group97[2][3]，
    导致设备残留旧密码 → 导入方案后原厂 App 判定加密。
  - 修复后：`parse97` 将 [4..7] 独立存入 `S.p.pw97`；`write97`（日常开关）保留原密码；
    `applyDspSingle`（导入方案）写 8 字节并把密码区清零，使方案为未加密状态。

## type=3 EQ 数据
- addr1=通道(0-7), addr2=频段(0-30)，每频段8字节:
  f676a=[0]+[1]<<8 (频率Hz), f677b=[2]+[3]<<8 (增益基准400), f678c=[4]+[5]<<8 (Q基准4), f679d=[6], f680e=[7]
- addr2>=31: 通道级参数 (滤波器类型/斜率/分频点等)

## 混音矩阵 (8 输出通道 × 24 输入源)
- 读取：cmd180 type3 addr1=通道(0-7) addr2=0 → 设备一次性回整包 (296字节):
  - [0..247] 31段EQ (每段8字节)
  - [248..263] 分频参数 (f696b/f697c/f698d../f706l)
  - [264..280] 混音项 0..16 (f707m,f708n,o..C, 各1字节 0-100)
  - [281] F, [282..283] G(16bit), [284..285] H(16bit), [286] D, [287] E
- 混音源索引 (APK i.a.x[]): 0=高电平1,1=高电平2,2=高电平3,3=高电平4,
  4=低电平左,5=低电平右,**6=蓝牙左,7=蓝牙右**,8=数字左,9=数字右,
  **10=播放器/OTG左,11=播放器/OTG右**,12+=其它
- 写入：cmd179 type3 addr1=通道, 每包8字节:
  - addr2=33 (0x21): 混音项 0..7
  - addr2=34 (0x22): 混音项 8..15
  - addr2=35 (0x23): 混音项 16..23 (字段布局特殊: 项18/19=G16bit, 项20/21=H16bit)
- 声场调节原理：只改蓝牙(项6/7)或OTG(项10/11)在8个通道的注入比例，
  按2D声场坐标到各喇叭的距离衰减计算权重，实现前后左右声像移动，不影响其它输入源

## 连接后初始化读取序列
1. cmd180 type4 addr136 len0
2. cmd180 type5 addr48 len8
3. cmd180 type4 addr146 len8
4. cmd180 type4 addr144 len8
5. cmd180 type4 addr145 len0
6. cmd180 type3 addr=0..7 len8 (8通道 EQ 首段)
7. cmd180 type4 addr134 i=1..6 len0
8. cmd180 type4 addr151 len0
9. cmd180 type4 addr150 len0

## 写入参数
修改后沿用 type/addr 结构，cmd=179，把对应字段打包进 payload 发送。

## 本地导入调音方案（.dspSingle）
PC 调音工具导出的 `.dspSingle` 是 JSON，字段与原 APK 内部模型 `b.a.f668b[ch]` / `b.a.f669c`
一一对应，可按 `k/b4.java` 的整包布局写回设备。

### 文件结构
```
info: {DeviceName, McuVersion, FileType}          // DeviceName 含 F68
system: {inputSource, mainVol, HighVOL, AUXVOL, BTVOL, CoaxialVOL, PlayerVOL, USBVOL, ...}
outPuts.outPut[8]: 每通道 {
  EQ[31]: {freq, level, bw, shfDb, type},          // level 基准 600=0dB
  mute, polar, gain, delay, polarS,
  hFreq, hFilter, hLevel, lFreq, lFilter, lLevel,   // 分频
  IN1Vol..IN19Vol,                                  // 混音矩阵
  AllPassType, AllPassQ, AllPassHz
}
```

### 通道整包 payload（296 字节，cmd=179 type=3 addr1=ch addr2=0 group=0）
布局来自 APK `k/b4.java` 序列化（`e.java` case 31/32/33/34/35 与之对应）：
```
[0..247]   31 段 EQ × 8B: freq(16LE) level(16LE) bw(16LE) shfDb(1) type(1)
[248]      f696b mute（喇叭开关，0=关）
[249]      f697c polar（相位）
[250..251] f698d gain   (16LE, ÷10 = dB)
[252..253] f699e delay  (16LE, 48步=1ms)
[254..255] f700f polarS (16LE)
[256..257] f701g hFreq  (16LE)；[258] hFilter；[259] hLevel
[260..261] f704j lFreq  (16LE)；[262] lFilter；[263] lLevel
[264..280] f707m,f708n,o..C = IN1Vol..IN17Vol（混音项 0..16）
[281]      F = AllPassType
[282..283] G = AllPassQ (16LE)
[284..285] H = AllPassHz (16LE)
[286]      D = IN18Vol；[287] E = IN19Vol
```
- `group=0` 表示写入当前生效配置（`b4.java` 保存方案时用 group=方案号写到存储槽）。
- 逐字段回退写入（当整包未落到当前配置时）：addr2=0..30 每段 EQ 8B；
  addr2=31 写 [248..255]；addr2=32 写 [256..263]；addr2=33 写 [264..271]；
  addr2=34 写 [272..279]；addr2=35 写 `[C,D,E,F,G_lo,G_hi,H_lo,H_hi]`（见 `e.java` case35）。
- 应用后回读 CH1 整包校验 gain/delay/EQ[0]，与期望不符自动回退逐字段写入。

### 写入范围（重要）
导入时**只写通道级参数**，系统级参数一律不写：

| 类别 | 是否写入 | 说明 |
|---|---|---|
| EQ（31 段） | ✅ | 整包 [0..247] |
| 通道控制（mute/polar/gain/delay/polarS） | ✅ | 整包 [248..255] |
| 分频（hFreq/hFilter/hLevel/lFreq/lFilter/lLevel） | ✅ | 整包 [256..263] |
| 混音（IN1Vol..IN19Vol） | ✅ | 整包 [264..280]、[286]、[287] |
| AllPass（Type/Q/Hz） | ✅ | 整包 [281..285] |
| `0x90` 音源 / 主音量 | ❌ | 保持设备原值 |
| `0x92` 音源音量 | ❌ | 保持设备原值 |
| `0x97` 系统开关 / 密码区 | ❌ | 保持设备原值 |

原因：原厂 App 把若干系统字段**直接当数组下标**使用（`q3.java` 用 `f709a` 索引 7 元数组、
`h4.java` 用 `R` 索引 2 元数组、`x3.java` 用 `T` 索引 6 元数组）。一旦写入越界值，
点开对应界面即数组越界崩溃。导入不碰这些字段，就不会引发闪退。

> 早期版本会写 `0x90/0x92/0x97`，已移除。密码区（`0x97` payload[4..7]）现在也不再被改动，
> 因此不会再意外清除或改写用户在设备上设置的方案密码。

## 设备修复：原厂 App 点「辅助音源」闪退

### 根因（已逆向确认）
`values-zh/strings.xml` 中 `mixer_source` = 「辅助音源」，对应弹窗 `k/h4.java`：

```java
// h4.java:32    按钮数组只有 2 个元素
public Button[] f4480d = new Button[2];
// h4.java:46-47  [0]=高电平(id_hi_level)  [1]=关闭(id_close)
// h4.java:42    索引来自 f669c.R
this.f4478b = getArguments().getInt("ST_DataOPT");
// h4.java:82    ← 崩溃点：R>=2 或 R<0 时数组越界
this.f4480d[this.f4478b].setBackgroundResource(R.drawable.btn_press);
```

`f669c.R` 即 `0x97` payload[0]（帧内 `bArr[14]`），**合法值只有 0 / 1**。

调用原厂预置只写通道数据（`type=3`）与少量系统字段，**不会重置 R**，所以一旦越界会永久闪退。

### 修复命令
1. 读回 `0x97`（8 字节），保存完整原始值。
2. 只把 payload[0]（R）置 `0`，`[1..7]`（S/T/U/密码）原样保留。
3. 写回 `cmd=179 type=4 addr=0x97 len=8`。
4. 再读回校验 payload[0] == 0。

### 防复发
- `parse97` 若读到 R>1，直接在通信日志告警。
- `write97` 对 R 强制钳制到 0/1，避免日常切换开关把越界值写回。
- 导入流程已完全不写 `0x97`，不会再污染该字段。
