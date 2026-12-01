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
