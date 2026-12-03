/* ============================================================
   DSP-F68 Web Bluetooth 调音台
   协议从 DSP-F68-Android-V1.0.0 APK 逆向得到
   ============================================================ */

'use strict';

// ---------- 协议常量 ----------
const UUID_SERVICE  = '0000ae30-0000-1000-8000-00805f9b34fb';
// APK g/b.java: ae02 注册通知回调(收到上报走 handler case2)，ae01 为写入特征值
const UUID_WRITE    = '0000ae01-0000-1000-8000-00805f9b34fb';
const UUID_NOTIFY   = '0000ae02-0000-1000-8000-00805f9b34fb';

const CMD_WRITE = 179;   // 0xB3 写参数
const CMD_READ  = 180;   // 0xB4 读参数
const CMD_RPT   = 102;   // 0x66 设备上报
const HEADER    = [0xA2, 0xA2, 0xA2, 0xA3];  // 帧头 3×A2 + A3
const END_BYTE  = 0xAA;
const MTU       = 20;    // 分包大小

const TYPE_SYS  = 4;     // 系统参数
const TYPE_EQ   = 3;     // EQ / 分频数据
const TYPE_INFO = 5;     // 版本信息

// ---------- 通道定义 ----------
const CHANNELS = ['前左','前右','后左','后右','中置','超低','左环绕','右环绕'];
// 音源选择只有 7 种 (APK k/q3.java + n/o2.java t0()): 0高电平 1低电平 2蓝牙 3光纤 4同轴 5播放器 6=OTG(usb_dac)
const SELECT_SOURCES = ['高电平','低电平','蓝牙','光纤','同轴','播放器','OTG'];
// 输入增益 8 路为混音输入通道(高电平1-4/低电平L-R/蓝牙L-R)，与音源选择不是一回事
const INPUT_SOURCES = ['高电平1','高电平2','高电平3','高电平4','低电平L','低电平R','蓝牙L','蓝牙R'];
const INPUT_VOL_NAMES = INPUT_SOURCES.slice(0,6);
// 原厂「音源音量」弹窗的 5 个音源 (k/x4.java + e.java case146)，对应 0x92 payload 前 5 字节 B..F
const SRC_VOL_NAMES = ['高电平','低电平','蓝牙','数字','播放器/OTG'];
const OUT_NAMES = ['前左','前右','后左','后右','中置','超低','后左环绕','后右环绕'];

const EQ_FREQ_LABELS = ['20','25','31','40','50','63','80','100','125','160','200','250','315','400','500','630','800','1k','1.2k','1.6k','2k','2.5k','3.1k','4k','5k','6.3k','8k','10k','12.5k','16k','20k'];

// 混音源标签 (来自 APK i.a.x[] / strings.xml)
const MIX_SOURCES = ['高电平1','高电平2','高电平3','高电平4','低电平左','低电平右',
  '蓝牙左','蓝牙右','数字左','数字右','播放器/OTG左','播放器/OTG右',
  'IN13','IN14','IN15','IN16','IN17','IN18','IN19','IN20','IN21','IN22','IN23','IN24'];
// 声场两个视图：
//   全局 = 不区分音源，直接调 0x91 各输出通道音量（本车实测蓝牙混音项无效，改用通道音量）
//   OTG 蓝牙 = 按音源走混音矩阵项 10/11（原厂有效路径）
const SOUND_FIELD_SOURCES = [
  {id:'bt',  name:'全局',     mode:'volume'},
  {id:'otg', name:'OTG 蓝牙', mode:'mix', l:10, r:11},
];
// 输出通道在 2D 声场中的相对方位 (x:左-右, y:后-前) —— 用于声场坐标→混音权重
const SPK_POS = [
  {x:-0.7,y: 0.8}, // 前左
  {x: 0.7,y: 0.8}, // 前右
  {x:-0.7,y:-0.6}, // 后左
  {x: 0.7,y:-0.6}, // 后右
  {x: 0.0,y: 0.9}, // 中置
  {x: 0.0,y: 0.0}, // 超低 (全向)
  {x:-0.9,y:-0.2}, // 左环绕
  {x: 0.9,y:-0.2}, // 右环绕
];
// 本车实际存在的输出通道：前左/前右/后左/后右/中置（无超低、无环绕）
// 声场只在这些通道间分配权重，其余通道保持设备原值不动
const SF_CH = [0,1,2,3,4];
// 原厂默认路由（居中状态），来源 j/c.java q()：
// 左类通道只取左声道 100，右类通道只取右声道 100，中置左右各 50 = (L+R)/2
const SF_ROUTE = [
  {l:100, r:0},   // 0 前左
  {l:0,   r:100}, // 1 前右
  {l:100, r:0},   // 2 后左
  {l:0,   r:100}, // 3 后右
  {l:50,  r:50},  // 4 中置 (左右各半混合)
];

// ---------- 全局状态 ----------
const S = {
  device: null, server: null, service: null,
  writeChar: null, notifyChar: null,
  connected: false, syncing: false, synced: false,
  deviceName: '',
  chGainBase: [0,0,0,0,0,0,0,0],  // 全局声场基准：同步时读回的各输出通道增益 f698d（居中=原值）
  chDelayBase: [0,0,0,0,0,0,0,0], // 全局声场基准：同步时读回的各输出通道延时 f699e（居中=原值）
  // 参数缓存 (对应 APK 的 b.f / b.e 结构)
  p: {
    // addr 0x90  (f709a..f715g)
    srcMode: 0, aux1: 0, master: 0, subLevel: 0, misc: [0,0,0,0],
    // addr 0x91  输出音量 8 路 + 扩展
    outVol: [0,0,0,0,0,0,0,0], outExt: [0,0,0,0,0,0,0,0,0,0,0,0],
    // addr 0x92  输入源增益 8 路
    inGain: [0,0,0,0,0,0,0,0],
    // addr 0x96 / 0x97
    group96: [0,0,0,0,0,0,0,0],
    bypass: 0, soundField: 0, group97: [0,0,0,0],
    // EQ [通道][频段] = {freq, gain, q, a, b}
    eq: Array.from({length:8},()=>Array.from({length:31},()=>({freq:1000,gain:400,q:4,a:0,b:0}))),
    // 通道级参数 [通道][31..]
    chParam: Array.from({length:8},()=>Array(10).fill(0)),
    // addr2=31 通道参数块 8 字节 [f696b喇叭开关, f697c相位, f698d×2, f699e×2(延时), f700f×2]
    chBlock: Array.from({length:8},()=>[1,0,0,0,0,0,0,0]),
    chBlockLoaded: false,   // 是否已从设备读到通道参数块
    // 混音矩阵 mix[输出通道 0..7][混音源 0..23]  值 0..100
    mix: Array.from({length:8},()=>Array(24).fill(0)),
    mixLoaded: false,   // 是否已从设备读到真实混音值（区分"读到的0"和"未读到的0"）
    // 设备自身信息
    devModel:'', devVer:'', groupCur:0,
    groups: ['','','','','','',''],   // 索引1..6 为设备存储的调音方案名
  },
  curGroup: 0,  // 当前正在读取的组号(响应配对兜底)
  rxWaiters: [], // 等待设备上报的 resolve 队列
  ui: { ch:0, band:0, mixSrc:6, preset:0 },  // preset: 当前调用的预置组号
  notifyBuf: [],   // 接收分包缓存
  frameCount: 0,
  delayReadAt: 0,  // 延时页面最近一次从设备读取的时间戳
};

// ---------- 工具 ----------
const $ = id => document.getElementById(id);
const hex = n => (n & 0xff).toString(16).toUpperCase().padStart(2,'0');
const u8 = n => (n < 0 ? n + 256 : n) & 0xff;
const le16 = bytes => (bytes[1]<<8) | bytes[0];
const clamp = (v,a,b)=>Math.max(a,Math.min(b,v));
// 把任意异常转成可读文本 (Bluefy 常抛出不带 message 的对象/字符串)
function errText(e){
  if(e===undefined||e===null) return '未知错误(空值)';
  if(typeof e==='string') return e;
  if(typeof e==='object'){
    const p=[];
    if(e.name) p.push(e.name);
    if(e.message) p.push(e.message);
    if(!p.length){ try{ const j=JSON.stringify(e); if(j&&j!=='{}') p.push(j); }catch(_){} }
    if(!p.length) p.push(String(e));
    return p.join(': ');
  }
  return String(e);
}

function toast(msg, ms=2000){
  const t=$('toast'); t.textContent=msg; t.classList.add('show');
  clearTimeout(t._t); t._t=setTimeout(()=>t.classList.remove('show'),ms);
}
function modal(title,msg){
  $('modalTitle').textContent=title; $('modalMsg').textContent=msg;
  $('modal').classList.add('show');
}
$('modalOk').onclick=()=>$('modal').classList.remove('show');

// 加载/同步时的转圈等待弹窗（无“确定”按钮，由流程结束自动关闭）
let loadingOpen=false;
let loadingFocus=null;
function showLoading(title,msg){
  if(loadingOpen) return false;
  loadingOpen=true;
  loadingFocus=document.activeElement;
  $('loadingTitle').textContent=title||'正在加载配置';
  $('loadingMsg').textContent=msg||'正在从设备读取参数，请稍候…';
  $('loadingModal').classList.add('show');
  document.querySelectorAll('body > header, #tabs, body > main, #modal').forEach(el=>el.inert=true);
  $('loadingModal').focus();
  return true;
}
function setLoadingMsg(msg){ const m=$('loadingMsg'); if(m) m.textContent=msg; }
function hideLoading(){
  $('loadingModal').classList.remove('show');
  document.querySelectorAll('body > header, #tabs, body > main, #modal').forEach(el=>el.inert=false);
  loadingOpen=false;
  loadingFocus?.focus();
  loadingFocus=null;
}

function logLine(cls, text){
  const l=$('commLog');
  const d=document.createElement('div'); d.className=cls; d.textContent=text;
  l.appendChild(d); l.scrollTop=l.scrollHeight;
  if(l.childElementCount>200) l.removeChild(l.firstChild);
}
function rawLine(text){
  const l=$('rawLog');
  if(l.textContent==='等待数据…') l.textContent='';
  const d=document.createElement('div'); d.textContent=text;
  l.appendChild(d); l.scrollTop=l.scrollHeight;
  if(l.childElementCount>100) l.removeChild(l.firstChild);
}

// ---------- 帧构建 / 解析 ----------
/** 构建发送帧: A2 A2 A3 | cmd | h | group(i) | type | addr1 | addr2 | j | k | len lo | len hi | payload | xor | AA
 *  group = 原 App f4358i，位于 bArr[6]；方案名读取/调用时用它传组号，不能放进 addr2。 */
function buildFrame(cmd, type, addr1, addr2, payload, group=0){
  payload = payload || [];
  const len = payload.length;
  const total = len + 16;
  const f = new Uint8Array(total);
  f.set(HEADER,0);
  f[4]=cmd; f[5]=1; f[6]=group&0xff; f[7]=type; f[8]=addr1; f[9]=addr2;
  f[10]=0; f[11]=0;
  f[12]=len & 0xff; f[13]=(len>>8)&0xff;
  for(let i=0;i<len;i++) f[14+i]=u8(payload[i]);
  // xor: cmd(索引4) ^ frame[5..len+13]
  let x = f[4];
  for(let i=0;i<len+9;i++) x ^= f[5+i];
  f[len+14]=u8(x);
  f[len+15]=END_BYTE;
  return f;
}

/** 解析接收帧（去掉 A2A2A3 头后从 cmd 开始），返回 {cmd,type,addr1,addr2,len,payload} 或 null */
function parseFrame(f){
  if(f.length < 12) return null;
  const len = le16([f[8],f[9]]);
  if(len < 0 || len > 800 || f.length < len+12) return null;
  // 校验
  let x=f[0]; for(let i=0;i<len+9;i++) x^=f[1+i];
  if(f[len+10]!==u8(x)) return null;
  if(f[len+11]!==END_BYTE) return null;
  const payload=[];
  for(let i=0;i<len;i++) payload.push(f[10+i]);
  return {cmd:f[0],h:f[1],group:f[2],type:f[3],addr1:f[4],addr2:f[5],j:f[6],k:f[7],len,payload};
}

// ---------- BLE 通信 ----------
async function sendFrame(frame){
  if(!S.writeChar) throw new Error('未连接');
  const ch=S.writeChar;
  for(let off=0; off<frame.length; off+=MTU){
    const chunk = frame.slice(off, off+MTU);
    try{
      await ch.writeValue(chunk);
    }catch(e){
      // Bluefy(iOS) 对 write-with-response 支持不稳定，回退到无响应写入
      if(typeof ch.writeValueWithoutResponse==='function'){
        try{ await ch.writeValueWithoutResponse(chunk); }
        catch(e2){ throw new Error(errText(e)+' | 回退写入失败: '+errText(e2)); }
      } else {
        throw new Error(errText(e));
      }
    }
    if(frame.length>MTU) await delay(80);
  }
  logLine('tx','TX '+Array.from(frame).map(hex).join(' '));
}
const delay = ms => new Promise(r=>setTimeout(r,ms));

async function send(cmd,type,a1,a2,payload,group=0){
  await sendFrame(buildFrame(cmd,type,a1,a2,payload,group));
}

// 原 App 是"发一条 → 等设备上报 → 再发下一条"的队列机制（见 APK case2 handler）。
// 连续快速发多条命令会让设备来不及处理、无上报。这里复刻该节奏，并按命令匹配上报，
// 避免 6 个方案名请求被其它 RPT 抢答导致名称错位/丢失。
async function sendWait(cmd,type,a1,a2,payload,timeout=900,group=0){
  let waiter=null;
  const p=new Promise(resolve=>{
    waiter={
      type, addr1:a1, addr2:a2, group,
      // 方案名读取：组号在 bArr[6](group)，回包若不带组号用它兜底
      expectGroup:(type===TYPE_SYS && a1===0x86 && group>=1 && group<=6) ? group : 0,
      resolve
    };
    waiter.timer=setTimeout(()=>{
      const i=S.rxWaiters.indexOf(waiter);
      if(i>=0) S.rxWaiters.splice(i,1);
      waiter.resolve(false);
    },timeout);
  });
  // 先登记等待，再发送，避免设备在写入期间就上报而错过
  S.rxWaiters.push(waiter);
  try{
    await send(cmd,type,a1,a2,payload,group);
  }catch(e){
    const i=S.rxWaiters.indexOf(waiter);
    if(i>=0) S.rxWaiters.splice(i,1);
    clearTimeout(waiter.timer);
    throw e;
  }
  return await p;
}

// 用收到的 RPT 匹配一条待应答命令；返回匹配到的 waiter（已出队）
function takeWaiter(r){
  if(!S.rxWaiters.length) return null;
  // 优先精确匹配 type + addr1 + 组号(group) + addr2
  let i=S.rxWaiters.findIndex(w=>w.type===r.type && w.addr1===r.addr1 &&
    (w.group||0)===(r.group||0) && w.addr2===r.addr2);
  // 方案名读取：回包组号常为0而请求带组号，按 type+addr1 匹配最早一条，再由 expectGroup 兜底
  if(i<0 && !(r.type===TYPE_SYS && r.addr1===0x86))
    i=S.rxWaiters.findIndex(w=>w.type===r.type && w.addr1===r.addr1 && w.addr2===r.addr2);
  if(i<0) i=S.rxWaiters.findIndex(w=>w.type===r.type && w.addr1===r.addr1);
  if(i<0) return null;
  const [w]=S.rxWaiters.splice(i,1);
  clearTimeout(w.timer);
  w.resolve(true);
  return w;
}

// ---------- 接收处理 ----------
function onNotify(event){
  const v = event.target.value;      // DataView
  const bytes = new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  rawLine('RX '+Array.from(bytes).map(hex).join(' '));
  logLine('rx','RX 收到 '+bytes.length+' 字节');
  for(const b of bytes) S.notifyBuf.push(b);
  // 等完整帧解析出来后再唤醒对应命令，避免分包误触发
  parseNotifyBuffer();
}

function parseNotifyBuffer(){
  let guard=0;
  while(S.notifyBuf.length>=4 && guard++<50){
    // 找帧头 A2 A2 A2 A3 (4字节)
    let start=-1;
    for(let i=0;i<=S.notifyBuf.length-4;i++){
      if(S.notifyBuf[i]===0xA2&&S.notifyBuf[i+1]===0xA2&&
         S.notifyBuf[i+2]===0xA2&&S.notifyBuf[i+3]===0xA3){start=i;break;}
    }
    if(start<0){
      logLine('er','上报数据无帧头，已丢弃: '+S.notifyBuf.slice(0,16).map(hex).join(' '));
      S.notifyBuf.length=0; return;
    }
    if(start>0) S.notifyBuf.splice(0,start);
    // buf[0..3]=头, buf[4]=cmd, buf[12..13]=len
    if(S.notifyBuf.length<14) return;
    const len = le16([S.notifyBuf[12],S.notifyBuf[13]]);
    if(len>800) { S.notifyBuf.splice(0,4); return; }
    // 完整帧长 = 4(头) + len + 12(body) = len+16
    const need = len+16;
    if(S.notifyBuf.length < need) return;  // 等待后续分包
    const frame = S.notifyBuf.slice(0, need);
    S.notifyBuf.splice(0, need);
    // body 从 cmd 开始（去掉4字节头）
    const body = frame.slice(4);
    const parsed = parseFrame(body);
    rawLine('RX '+Array.from(frame).map(hex).join(' '));
    if(parsed){
      const w=takeWaiter(parsed);
      // 方案名回包若没带组号(bArr[6])，用请求时的组号补齐，避免名称错位
      if(w && w.expectGroup && !(parsed.group>=1 && parsed.group<=6)){
        parsed.group=w.expectGroup;
      }
      handleRpt(parsed);
    }
    else logLine('er','校验失败，丢弃帧 len='+len);
  }
}

// ---------- 处理设备上报 ----------
function handleRpt(r){
  if(r.cmd!==CMD_RPT) return;
  const P=r.payload;
  if(r.type===TYPE_SYS){
    switch(r.addr1){
      case 0x90: parse90(P); break;
      case 0x91: parse91(P); break;
      case 0x92: parse92(P); break;
      case 0x96: parse96(P); break;
      case 0x97: parse97(P); break;
      case 0x86: parse86(r.group, P); break;  // 方案名称，组号在 bArr[6](group)
      case 0x88: parse88(P); break;           // 设备型号字符串
    }
    logLine('rx',`RPT SYS addr=0x${hex(r.addr1)} len=${r.len}`);
  } else if(r.type===TYPE_EQ){
    if(r.addr2>=31){
      S.p.chParam[r.addr1][r.addr2-31]=P;
    } else {
      for(let b=0;b<Math.floor(P.length/8) && b<31;b++){
        const o=b*8;
        S.p.eq[r.addr1][b]={freq:le16([P[o],P[o+1]]),gain:le16([P[o+2],P[o+3]]),
          q:le16([P[o+4],P[o+5]]),a:P[o+6],b:P[o+7]};
      }
      // 同一整包尾部含 24 个混音值 (EQ 31*8=248, 分频16, 混音从 264 起)
      // 混音项 0..16 位于 P[264..280]，其余按设备实际布局
      if(P.length>=281){
        S.p.mixLoaded=true;
        for(let m=0;m<17;m++) S.p.mix[r.addr1][m]=P[264+m];
        // 项17=F(281), 项18/19=G(282/283 低高), 项20/21=H(284/285), 项22=D(286),项23=E(287)
        S.p.mix[r.addr1][17]=P[281];
        S.p.mix[r.addr1][18]=P[282]; S.p.mix[r.addr1][19]=P[283];
        S.p.mix[r.addr1][20]=P[284]; S.p.mix[r.addr1][21]=P[285];
        S.p.mix[r.addr1][22]=P[286]; S.p.mix[r.addr1][23]=P[287];
        // 通道参数块 (offset 248..255)：f696b 喇叭开关 / f697c 相位 / f698d,f699e,f700f
        if(P.length>=256){
          S.p.chBlock[r.addr1]=[P[248],P[249],P[250],P[251],P[252],P[253],P[254],P[255]];
          S.p.chBlockLoaded=true;
        }
      }
      logLine('rx',`RPT EQ ch=${r.addr1+1} band-base=${r.addr2} len=${r.len}`);
    }
    renderEq(); updateEqInfo(); renderSoundField(); renderDelay();
  } else if(r.type===TYPE_INFO){
    parseInfo(r.addr1,P);
  }
}

function parse90(P){
  if(P.length<8) return;
  S.p.srcMode=P[0]; S.p.aux1=P[1]; S.p.master=le16([P[2],P[3]]); S.p.subLevel=P[4];
  S.p.misc=[P[5],P[6],P[7],0];
  S.p.groupCur=S.p.master;  // f711c = 当前音效组号
  // 校验日志：0x90 是音源/主设置的核心包。记录原始字节与两个关键字段，
  // 便于定位“同步后高电平音源消失”：srcMode=音源(0=高电平)，f713e=输入源开关(0可能被关)。
  const srcName=SELECT_SOURCES[P[0]]||('未知'+P[0]);
  logLine('sys',`0x90 读回: 原始=[${Array.from(P).map(hex).join(' ')}] 音源=${P[0]}(${srcName}) 输入源开关f713e=${P[5]}`);
  renderSysParams(); renderSources(); renderHome();
}
function parse91(P){
  if(P.length<8) return;
  for(let i=0;i<8;i++) S.p.outVol[i]=P[i];
  for(let i=0;i<Math.min(12,Math.floor((P.length-8)/2));i++) S.p.outExt[i]=le16([P[8+i*2],P[9+i*2]]);
  renderOutputVol();
}
function parse92(P){
  if(P.length<8) return;
  for(let i=0;i<8;i++) S.p.inGain[i]=P[i];
  renderInputGain();
}
function parse96(P){
  for(let i=0;i<8;i++) S.p.group96[i]=P[i]||0;
}
function parse97(P){
  if(P.length<4) return;
  S.p.bypass=P[0]; S.p.soundField=P[1]; S.p.group97=[P[2],P[3],P[4]||0,P[5]||0];
  renderToggles();
}
// GBK 解码（浏览器 TextDecoder 支持 gbk）
function gbkDecode(bytes){
  try{ return new TextDecoder('gbk').decode(new Uint8Array(bytes)); }
  catch(e){ return bytes.map(b=>String.fromCharCode(b)).join(''); }
}
// 设备型号字符串 (addr 0x88): payload[0..] 为型号, 如 DSP-F680-MK1-V3.3
function parse88(P){
  const s=gbkDecode(P).replace(/\0/g,'').trim();
  if(s){ S.p.devModel=s; $('infoModel').textContent=s; logLine('sys','设备型号: '+s); }
}
// 调音方案名称 (addr 0x86, i=组号): 原 App 用 16 字节 int 数组存 GBK 名称，
// 解析时会跳过 0 字节再拼成字符串（见 APK k/b4.java），这里保持一致。
function parse86(grp,P){
  const g = (grp>=1&&grp<=6) ? grp : S.curGroup;
  if(g<1||g>6) return;
  const bytes=[];
  for(let i=0;i<16;i++){
    const b=P[i]||0;
    if(b!==0) bytes.push(b);
  }
  let s=gbkDecode(bytes).replace(/\0/g,'').replace(/[\x00-\x1f\x7f]/g,'').trim();
  S.p.groups[g]=s || ('预置 '+g);
  logLine('sys',`方案${g}: ${S.p.groups[g]} (grp=${grp} raw ${P.slice(0,16).map(hex).join(' ')})`);
  renderHome();
}
function parseInfo(a1,P){
  if(P.length>0 && a1===0x30){
    const str=gbkDecode(P).replace(/\0/g,'').trim();
    if(str){ S.p.devVer=str; $('infoVer').textContent=str; logLine('sys','版本: '+str); }
  }
}

// ---------- 连接 / 同步 ----------
let connectingFlag=false;
async function connect(showAll=false){
  if(connectingFlag) return;
  if(!navigator.bluetooth){
    modal('浏览器不支持','当前浏览器不支持 Web Bluetooth。请安装并使用 <b>Bluefy</b> 浏览器（iOS），或桌面 Chrome / Edge。');
    return;
  }
  connectingFlag=true;
  setStatus('connecting','连接中…');
  logLine('sys',showAll?'正在扫描蓝牙设备（显示全部）…':'正在扫描蓝牙设备（仅显示 DSP）…');
  try{
    let dev;
    if(showAll){
      // 手动兜底：列出所有设备，连接时仍会校验服务 UUID，选错设备会被拒绝
      dev = await navigator.bluetooth.requestDevice({acceptAllDevices:true, optionalServices:[UUID_SERVICE]});
    }else{
      // 默认按广播名前缀过滤，避免 Bluefy 选择器里出现无关蓝牙设备
      try{
        dev = await navigator.bluetooth.requestDevice({
          filters:[{namePrefix:'DSP'}], optionalServices:[UUID_SERVICE]
        });
      }catch(e){
        // 用户取消 / 列表为空时不要自动弹第二次，交给“显示全部设备”入口
        if(e && e.name==='NotFoundError') throw e;
        // 某些浏览器不支持 namePrefix，退回列出全部设备
        if(e.name==='TypeError' || /filter|option/i.test(errText(e)||'')){
          dev = await navigator.bluetooth.requestDevice({acceptAllDevices:true, optionalServices:[UUID_SERVICE]});
        } else throw e;
      }
    }
    S.device=dev; S.deviceName=dev.name||'未知设备';
    dev.addEventListener('gattserverdisconnected',onDisconnected);
    logLine('sys','已选择: '+S.deviceName+' , 正在连接 GATT…');
    setStatus('connecting','正在连接…');
    S.server=await dev.gatt.connect();
    let service;
    try{
      service = await S.server.getPrimaryService(UUID_SERVICE);
    }catch(e){
      modal('设备不匹配',
        '已连接到「'+S.deviceName+'」，但它没有提供 DSP-F68 的服务（'+UUID_SERVICE+'）。<br>'+
        '请选择名称里同时含 <b>DSP</b> 和 <b>F68</b> 的设备。若列表中看不到，请确认设备已通电且未被原厂 App 占用。');
      try{ await dev.gatt.disconnect(); }catch(_){}
      throw e;
    }
    S.service=service;
    S.writeChar=await S.service.getCharacteristic(UUID_WRITE);
    S.notifyChar=await S.service.getCharacteristic(UUID_NOTIFY);
    await S.notifyChar.startNotifications();
    S.notifyChar.addEventListener('characteristicvaluechanged',onNotify);
    S.connected=true;
    setStatus('on','已连接');
    $('infoName').textContent=S.deviceName;
    $('infoState').textContent='已连接';
    toast('连接成功，开始同步数据');
    await syncAll();
  }catch(err){
    const et=errText(err);
    logLine('er','连接失败: '+et);
    setStatus('off','连接失败');
    let msg;
    if(err && err.name==='NotFoundError') msg='未选择设备或已取消。若过滤后的列表里没有设备，请确认设备已通电、手机蓝牙已开、原厂 App 已断开，或点“显示全部设备”手动选择。';
    else if(err && err.name==='SecurityError') msg='蓝牙权限被拒绝，请在 Bluefy / iOS 设置中允许蓝牙访问后重试。';
    else if(/service|characteristic/i.test(et)) msg='选中的设备不是 DSP-F68，或设备服务暂不可用，请重新选择。';
    else msg=et;
    modal('连接失败', msg);
  }finally{
    connectingFlag=false;
  }
}

async function syncAll(){
  if(!S.connected) { toast('请先连接设备'); return; }
  if(!showLoading('正在加载配置','正在从设备读取参数，请稍候…')) return;
  S.syncing=true; S.synced=false;
  $('infoSync').textContent='同步中…';
  logLine('sys','开始同步参数…');
  let ok=0, fail=0, done=0;
  const TOTAL=22; // 设备型号/版本/增益/主设置/输出 + 8×EQ混音 + 6×方案名 + 开关/方案组 + 同步后校验0x90
  // 逐条执行：单条命令失败不阻断其它参数读取，便于定位到底哪条命令有问题
  const step = async (label, fn)=>{
    done++;
    setLoadingMsg('正在读取（'+done+'/'+TOTAL+'）：'+label);
    try{
      if(await fn()===false) throw new Error('无应答');
      ok++;
      logLine('sys','✓ '+label);
    }
    catch(e){ fail++; logLine('er','✗ '+label+' 失败: '+errText(e)); }
  };
  try{
    // 连接后初始化序列 (来自原 App)，每条都等设备上报后再发下一条
    await step('设备型号',      ()=>sendWait(CMD_READ,TYPE_SYS,0x88,119,[]));
    await step('固件版本',      ()=>sendWait(CMD_READ,TYPE_INFO,48,0,[0,0,0,0,0,0,0,0]));
    await step('输入源增益',    ()=>sendWait(CMD_READ,TYPE_SYS,0x92,0,[0,0,0,0,0,0,0,0]));
    await step('主设置',        ()=>sendWait(CMD_READ,TYPE_SYS,0x90,0,[0,0,0,0,0,0,0,0]));
    await step('输出音量',      ()=>sendWait(CMD_READ,TYPE_SYS,0x91,0,[]));
    for(let ch=0;ch<8;ch++){
      await step('EQ/混音 CH'+(ch+1), ()=>sendWait(CMD_READ,TYPE_EQ,ch,0,[0,0,0,0,0,0,0,0]));
    }
    // 设备内存储的 6 个调音方案名称：组号在 bArr[6](group)，addr2=0（见原 App EmployService case2）
    for(let g=1;g<=6;g++){
      await step('方案'+g+'名称', async()=>{
        S.curGroup=g;
        return await sendWait(CMD_READ,TYPE_SYS,0x86,0,[],900,g);
      });
    }
    await step('系统开关',      ()=>sendWait(CMD_READ,TYPE_SYS,0x97,0,[]));
    await step('方案组',        ()=>sendWait(CMD_READ,TYPE_SYS,0x96,0,[]));
    await delay(200); // 等最后几包设备上报处理完
    // 同步后校验：再读一次 0x90，看同步过程是否改了音源/输入源开关。
    // parse90 会打印每次读回的音源与 f713e；这里额外标注“同步后”，便于与上面“主设置”那条对比。
    await step('同步后校验0x90',async()=>{
      if(!await sendWait(CMD_READ,TYPE_SYS,0x90,0,[0,0,0,0,0,0,0,0])) return false;
      const sn=SELECT_SOURCES[S.p.srcMode]||('未知'+S.p.srcMode);
      logLine('sys',`【同步后校验】当前音源=${S.p.srcMode}(${sn}) 输入源开关f713e=${S.p.misc[0]}`);
    });
    // 诊断快照：定位"连接后通道逐个静音"。EQ整包已读回输出音量/喇叭开关/各源混音值，打印出来便于对比。
    logLine('sys',`【通道诊断】输出音量8路(0x91)=${S.p.outVol.join('/')}`);
    if(S.p.chBlockLoaded){
      logLine('sys',`【通道诊断】喇叭开关(前左/前右/后左/后右/前中)=${S.p.chBlock.slice(0,5).map(b=>b[0]?1:0).join('/')}`);
    }else{
      logLine('sys','【通道诊断】喇叭开关未读到');
    }
    if(S.p.mixLoaded){
      const NM=['前左','前右','后左','后右','前中'];
      for(let ch=0;ch<5;ch++){
        const m=S.p.mix[ch]||[];
        logLine('sys',`  ${NM[ch]}: 高电平${m.slice(0,4).join('/')} 低电平${m.slice(4,6).join('/')} 蓝牙${m.slice(6,8).join('/')} OTG${m.slice(10,12).join('/')}`);
      }
    }else{
      logLine('sys','【通道诊断】混音矩阵未读到');
    }
    // 同步完成后初始化两个声场视图：
    //   全局视图：锁定各通道增益 f698d 与延时 f699e 为基准（居中=保持设备当前值），坐标居中
    //   OTG蓝牙视图：用设备混音项10/11反推该源原有声场坐标
    if(S.p.chBlockLoaded){
      for(let ch=0;ch<8;ch++){
        const b=S.p.chBlock[ch];
        S.chGainBase[ch]=b[2]|(b[3]<<8);   // f698d 增益 16位 little-endian
        S.chDelayBase[ch]=b[4]|(b[5]<<8);  // f699e 延时 16位 little-endian
      }
      logLine('sys','【全局声场】各通道增益基准(dB)='+S.chGainBase.slice(0,5).map(g=>(g/10).toFixed(1)).join('/'));
      logLine('sys','【全局声场】各通道延时基准(步)='+S.chDelayBase.slice(0,5).join('/'));
    }else{
      logLine('er','【全局声场】未读到通道参数块，全局视图写入会被阻止');
    }
    SF.pos.bt.x=0; SF.pos.bt.y=0;
    if(S.p.mixLoaded){
      const otg=SOUND_FIELD_SOURCES.find(s=>s.id==='otg');
      if(otg){ const f=fieldFromMix(otg); if(f){ SF.pos.otg.x=f.x; SF.pos.otg.y=f.y; } }
    }
    try{ renderAll(); }catch(e){ logLine('er','界面渲染异常: '+errText(e)); }
    S.synced = ok>0;
    if(fail===0){
      $('infoSync').textContent='同步完成';
      logLine('sys',`参数同步完成 (${ok}/${ok})`);
      toast('数据同步完成');
    }else{
      $('infoSync').textContent=`部分同步 ${ok}/${ok+fail}`;
      logLine('er',`同步结束: ${ok} 项成功, ${fail} 项失败`);
      toast(`同步完成 ${ok} 项，${fail} 项失败（详见通信日志）`,3500);
    }
  }finally{ hideLoading(); S.syncing=false; }
}

function disconnect(){
  if(S.device && S.device.gatt.connected) S.device.gatt.disconnect();
  onDisconnected();
}
function onDisconnected(){
  S.connected=false; S.writeChar=null; S.notifyChar=null; S.synced=false;
  S.p.mixLoaded=false;  // 断开后回到预测值显示
  S.p.chBlockLoaded=false;  // 喇叭开关回到默认开启显示
  setStatus('off','未连接');
  $('infoState').textContent='未连接';
  $('infoSync').textContent='–';
  logLine('sys','已断开');
}

function setStatus(kind,txt){
  $('statusTxt').textContent=txt;
  const chip=$('statusChip');
  if(chip) chip.title = kind==='on' ? '点击断开连接' : '点击连接蓝牙设备';
  const dot=$('statusDot'); dot.className='dot';
  if(kind==='on') dot.classList.add('on');
  else if(kind==='connecting') dot.classList.add('warn');
}

// ---------- 参数写入 ----------
async function write90(){
  const P=[S.p.srcMode, S.p.aux1, S.p.master&0xff,(S.p.master>>8)&0xff, S.p.subLevel,
           ...S.p.misc.slice(0,3)];
  await send(CMD_WRITE,TYPE_SYS,0x90,0,P);
  toast('主设置已写入');
}

// 复刻 APK k/a4.java 的“recall”：临时把 f713e 置 0，逐通道从预置组读取 EQ，再恢复主设置
async function recallPreset(g){
  if(!S.connected){toast('请先连接设备');return;}
  if(g<1||g>6) return;
  const vals=[S.p.srcMode,S.p.aux1,S.p.master&0xff,(S.p.master>>8)&0xff,S.p.subLevel,
              S.p.misc[0]||0,S.p.misc[1]||0,S.p.misc[2]||0];
  if(!showLoading('正在调用配置','正在切换到预置方案 '+g+'，请稍候…')) return;
  try{
    await send(CMD_WRITE,TYPE_SYS,0x90,0,[vals[0],vals[1],vals[2],vals[3],vals[4],0,vals[6],vals[7]]);
    for(let ch=0;ch<8;ch++){
      setLoadingMsg('正在读取方案 '+g+' 的 EQ（'+(ch+1)+'/8 通道）…');
      // 组号必须放 group(bArr[6])，addr2=0（原厂 f4358i=i2、f4355f=0）；放 addr2 会读到当前方案
      await sendWait(CMD_READ,TYPE_EQ,ch,0,[],1200,g);
    }
    setLoadingMsg('正在恢复主设置…');
    await send(CMD_WRITE,TYPE_SYS,0x90,0,vals);
    S.ui.preset=g;
    renderHome(); renderSoundField();
    toast('已调用方案 '+g);
  }catch(e){
    toast('切换失败: '+errText(e));
  }finally{
    hideLoading();
  }
}
async function write91(){
  await send(CMD_WRITE,TYPE_SYS,0x91,0,S.p.outVol.slice(0,8));
  toast('输出音量已写入');
}
async function write92(){
  // 前 5 字节为原厂可见的音源音量；后 3 字节无 UI，保持读回的设备原值不误改
  await send(CMD_WRITE,TYPE_SYS,0x92,0,S.p.inGain.slice(0,8));
  toast('音源音量已写入');
}
async function write97(){
  await send(CMD_WRITE,TYPE_SYS,0x97,0,[S.p.bypass,S.p.soundField,S.p.group97[0],S.p.group97[1]]);
}
async function writeEqBand(ch,band){
  const e=S.p.eq[ch][band];
  const P=[e.freq&0xff,(e.freq>>8)&0xff, e.gain&0xff,(e.gain>>8)&0xff,
           e.q&0xff,(e.q>>8)&0xff, e.a&0xff, e.b&0xff];
  await send(CMD_WRITE,TYPE_EQ,ch,band,P);
  toast(`写入 CH${ch+1} 第${band+1}段`);
}
async function readEqBand(ch,band){
  await send(CMD_READ,TYPE_EQ,ch,band,[0,0,0,0,0,0,0,0]);
  toast(`读取 CH${ch+1} 第${band+1}段`);
}

// 写入某输出通道的混音矩阵字节 (idx33=项0-7, idx34=项8-15)
// 复刻 APK h/c/c/d/e.java case 33/34 的打包: 每项1字节, u8 值 0..100
async function writeMixGroup(ch, idx){
  const m=S.p.mix[ch];
  let P;
  if(idx===33)      P=[m[0],m[1],m[2],m[3],m[4],m[5],m[6],m[7]];
  else if(idx===34) P=[m[8],m[9],m[10],m[11],m[12],m[13],m[14],m[15]];
  else if(idx===35) P=[m[16],m[17],m[18],m[19],m[20],m[21],m[22],m[23]];
  else return;
  await send(CMD_WRITE,TYPE_EQ,ch,idx,P.map(u8));
}

// 喇叭开关（原厂输出通道页的喇叭图标 = f696b）
// 复刻 APK n/q2.java：0=关闭(静音)，非0=开启，点击时 0<->1 翻转。
// 该字段在 addr2=31 通道参数块 payload[0]（整包 offset 248），写整块 8 字节，其余字节保留设备原值。
const SPK_SW = [
  {ch:0, name:'前左 CH1'}, {ch:1, name:'前右 CH2'},
  {ch:2, name:'后吧台左 CH3'}, {ch:3, name:'后吧台右 CH4'},
  {ch:4, name:'前中 CH5'},
];
async function toggleSpeaker(ch){
  if(!S.connected){ toast('请先连接设备'); return; }
  if(!S.p.chBlockLoaded){ toast('请先同步设备数据'); return; }
  if(!showLoading('正在写入喇叭开关',`正在写入（1/1）：${OUT_NAMES[ch]}`)) return;
  try{
    const blk=S.p.chBlock[ch].slice();
    blk[0] = blk[0] ? 0 : 1;   // 原厂：非0→0（关），0→1（开）
    await send(CMD_WRITE,TYPE_EQ,ch,31,blk.map(u8));
    S.p.chBlock[ch]=blk;
    renderSpeakers();
  }finally{ hideLoading(); }
}

// 声场调节：按原厂路由写入某个源的左右声道混音值
// srcL/srcR 为混音项索引；L 项和 R 项写不同的值（左/右通道单声道，中置各半）
// 超低/环绕通道不写入，保持设备原有混音值
// 关键：写入前先从设备读回该通道当前真实混音值作为基底，只替换目标源的两项后整组写回。
// 混音按 8 项一组写入（组33=项0-7含高电平1-4/低电平L-R，组34=项8-15含数字/播放器OTG），
// 若直接用本地缓存整组写回，缓存不准时会把高电平等其它源清成 0 → 高电平没声音。
// 全局声场：不写混音矩阵，直接调各输出通道的增益 f698d 与延时 f699e
//   （原厂"输出通道"页的音量滑杆 + 延时滑杆，addr2=31 通道参数块
//    payload[2..3]=增益16位 值/10dB；payload[4..5]=延时16位，48步=1ms=34.6cm）
// 增益基准 chGainBase / 延时基准 chDelayBase = 同步时读回的设备原值；居中=完全恢复原值。
// 增益缩放（幅度定位）：
//   全前 → 后左/后右增益降到 0；全后 → 前排降到 0
//   全左 → 前右/后右降到 0；全右 → 前左/后左降到 0；中置(前中置)随后排衰减
// 延时偏移（时间定位，叠加在基准上，让声像朝目标方向移动）：
//   偏前 → 后排延时 +Δ、前排 −Δ；偏后 → 前排 +Δ、后排 −Δ
//   偏左 → 左声道 −Δ、右声道 +Δ（左先到，声像左移）；偏右 → 左声道 +Δ、右声道 −Δ
//   前中置只随前后变化、左右不变；Δ=48*坐标，clamp 到 ±48 步(±1ms)
// 只写本车存在的 5 个通道(0..4)；整块 8 字节写回时保留喇叭开关/相位/其它参数。
const GLOBAL_DELAY_MAX = 48;  // 最大延时偏移步数（48 步 = 1 ms）
function delayOffset(ch,x,y){
  const d=GLOBAL_DELAY_MAX;
  let off=0;
  if(ch===0)      off = d*( x - y);  // 前左：偏左(x<0)→−(提前)，偏前→−
  else if(ch===1) off = d*(-x - y);  // 前右：偏右(x>0)→−，偏前→−
  else if(ch===2) off = d*( x + y);  // 后左：偏左→−，偏后(y<0)→−
  else if(ch===3) off = d*(-x + y);  // 后右：偏右→−，偏后→−
  else if(ch===4) off = d*(-y);      // 前中置：只随前后，偏前→−
  return clamp(Math.round(off),-d,d);
}
function globalDelayTarget(ch,x,y){
  return clamp(S.chDelayBase[ch]+delayOffset(ch,x,y),0,960);
}
async function applyGlobalVolume(vals,x,y,linkDelay){
  if(!S.connected){toast('请先连接设备');return;}
  if(!S.p.chBlockLoaded){toast('请先同步设备数据');return;}
  const w=[
    vals[0]?vals[0].l:0,  // 前左(取L)
    vals[1]?vals[1].r:0,  // 前右(取R)
    vals[2]?vals[2].l:0,  // 后左(取L)
    vals[3]?vals[3].r:0   // 后右(取R)
  ];
  // 中置(前中置) 权重：仅随前后衰减，左右不改变总量； vals[4].l+vals[4].r = front
  const center=(vals[4]?vals[4].l+vals[4].r:100);
  for(let ch=0;ch<5;ch++){
    setLoadingMsg(`正在写入（${ch+1}/${SF_CH.length}）：${OUT_NAMES[ch]}`);
    const pct = ch===4 ? center : w[ch];
    // 增益：按声场权重缩放基准
    const gain=clamp(Math.round((S.chGainBase[ch]||0)*pct/100),0,600);
    // 延时：在基准上叠加与声场方向对应的偏移（近侧提前、远侧延后）
    const blk=S.p.chBlock[ch].slice();
    blk[2]=gain&0xff; blk[3]=(gain>>8)&0xff;   // f698d 增益 16位 little-endian
    if(linkDelay){
      const dly=globalDelayTarget(ch,x,y);
      blk[4]=dly&0xff; blk[5]=(dly>>8)&0xff;   // f699e 延时 16位 little-endian
    }
    await send(CMD_WRITE,TYPE_EQ,ch,31,blk.map(u8));
    S.p.chBlock[ch]=blk;
  }
  renderSoundField();
  toast(linkDelay?'全局声场已写入（音量＋延时）':'全局声场已写入（音量）');
}

// 依据当前声场视图分派：全局→各通道增益(f698d)；OTG蓝牙→混音矩阵(项10/11)
async function applySoundField(srcL,srcR,vals){
  if(!S.connected){toast('请先连接设备');return;}
  const changed33=[],changed34=[];
  for(const ch of SF_CH){
    setLoadingMsg(`正在读取（${ch+1}/${SF_CH.length}）：${OUT_NAMES[ch]}`);
    // 读整包(addr2=0)把设备当前混音值刷新进 S.p.mix[ch]，作为写回基底
    const got=await sendWait(CMD_READ,TYPE_EQ,ch,0,[0,0,0,0,0,0,0,0]);
    if(!got) throw new Error(OUT_NAMES[ch]+'读取超时');
  }
  for(const ch of SF_CH){
    const v=vals[ch]||{l:0,r:0};
    const lv=clamp(Math.round(v.l),0,100), rv=clamp(Math.round(v.r),0,100);
    S.p.mix[ch][srcL]=lv;
    S.p.mix[ch][srcR]=rv;
    if(srcL<8||srcR<8) changed33.push(ch);
    if(srcL>=8||srcR>=8) changed34.push(ch);
  }
  // 逐通道发送受影响的组
  let done=0;
  const total=changed33.length+changed34.length;
  for(const [group,channels] of [[33,changed33],[34,changed34]]){
    for(const ch of channels){
      setLoadingMsg(`正在写入（${++done}/${total}）：${OUT_NAMES[ch]}`);
      await writeMixGroup(ch,group);
    }
  }
  renderSoundField();
  toast('声场已写入设备');
}

// ---------- 首页设备概览 ----------
const SRC_NAMES = SELECT_SOURCES;
function renderHome(){
  const model=$('infoModel'); if(!model) return;
  model.textContent=S.p.devModel||'–';
  const ver=$('infoVer'); if(ver) ver.textContent=S.p.devVer||'–';
  // 当前音源
  const srcName=SRC_NAMES[S.p.srcMode]||('音源'+S.p.srcMode);
  const cur=$('homeSrc'); if(cur) cur.textContent=srcName;
  // 主音源衰减比例 (0x97 的 S 字段) / 当前方案号
  const mv=$('homeMaster'); if(mv) mv.textContent=S.p.soundField;
  const sub=$('homeSub'); if(sub) sub.textContent=S.p.groupCur;
  // 输出音量摘要
  const ov=$('homeOutVol');
  if(ov) ov.textContent=S.p.outVol.slice(0,8).map(v=>v).join(' / ');
  // 调音方案列表
  const box=$('homeGroups');
  if(box){
    if(!box.childElementCount){
      box.innerHTML=Array.from({length:6},(_,i)=>
        `<div class="preset" data-g="${i+1}"><span class="ic">${i+1}</span><span class="nm" id="grpName${i+1}">预置 ${i+1}</span></div>`
      ).join('');
    }
    for(let g=1;g<=6;g++){
      const nm=$('grpName'+g);
      if(nm) nm.textContent=S.p.groups[g]||('预置 '+g);
      const cell=box.querySelector('.preset[data-g="'+g+'"]');
      if(cell) cell.classList.toggle('active', S.ui.preset===g);
    }
  }
}

// ---------- 声场调节 ----------
// 每个音源各自保存一套声场坐标，切换 tab 只切换当前源，互不覆盖
// x:-1左..1右, y:-1后..1前
let SF = { pos:{ bt:{x:0,y:0}, otg:{x:0,y:0} }, src:'bt' };
Object.defineProperty(SF,'x',{ get(){return SF.pos[SF.src].x}, set(v){SF.pos[SF.src].x=v} });
Object.defineProperty(SF,'y',{ get(){return SF.pos[SF.src].y}, set(v){SF.pos[SF.src].y=v} });

// 由声场坐标计算各通道的 L/R 混音值（0..100）：
//   前后滑块控制前/后排比例：全前 → 后排为 0，全后 → 前排为 0
//   左右滑块控制左/右声道比例：全左 → 右声道为 0，全右 → 左声道为 0
//   中置是「前中置」：随前后系数衰减（全后归零），左右调节其 L/R 混合比例
//   居中保持原厂满值（前/后/左/右均 100，中置 L=R=50）；超低/环绕不参与
function sfMix(x,y){
  // y: -1 全后 ... 0 居中 ... +1 全前
  // x: -1 全左 ... 0 居中 ... +1 全右
  const front = y>=0 ? 100 : Math.round(100*(1+y));
  const rear  = y<=0 ? 100 : Math.round(100*(1-y));
  const left  = x<=0 ? 100 : Math.round(100*(1-x));
  const right = x>=0 ? 100 : Math.round(100*(1+x));
  const out = new Array(8).fill(null);
  // 0 前左(左声道) 1 前右(右声道) 2 后左(左声道) 3 后右(右声道) 4 中置(左右各半)
  out[0]={l:Math.round(front*left/100),  r:0};
  out[1]={l:0, r:Math.round(front*right/100)};
  out[2]={l:Math.round(rear*left/100),   r:0};
  out[3]={l:0, r:Math.round(rear*right/100)};
  // 4 前中置：左右满值按比例分配（居中 L50/R50，全左 L100/R0，全右 L0/R100），再乘前后系数
  out[4]={l:Math.round(50*(1-x)*front/100), r:Math.round(50*(1+x)*front/100)};
  return out;
}

// 从设备已读回的混音矩阵反推声场坐标：切换源时还原该源原有设置
// front/rear 中至少一个为 100，left/right 中至少一个为 100，据此还原 x/y
function fieldFromMix(src){
  if(!S.p.mixLoaded) return null;
  const m=S.p.mix;
  const FL=m[0][src.l], FR=m[1][src.r], RL=m[2][src.l], RR=m[3][src.r];
  if([FL,FR,RL,RR].some(v=>v===undefined)) return null;
  const front=Math.max(FL,FR), rear=Math.max(RL,RR);
  if(front===0&&rear===0) return null;
  const y = front>=rear ? (1-rear/100) : (front/100-1);
  let x=0;
  if(front>=rear && front>0) x = FL>=FR ? (FR/front-1) : (1-FL/front);
  else if(rear>0)            x = RL>=RR ? (RR/rear-1) : (1-RL/rear);
  return {x:clamp(x,-1,1), y:clamp(y,-1,1)};
}

function renderSoundField(){
  const sx=$('sfX'); if(!sx) return;
  // 源选择按钮高亮
  document.querySelectorAll('#sfSrcBtns .sf-src').forEach(b=>b.classList.toggle('on',b.dataset.src===SF.src));
  document.querySelectorAll('#sfQuick button').forEach(b=>
    b.classList.toggle('on',parseFloat(b.dataset.x)===SF.x && parseFloat(b.dataset.y)===SF.y));
  const src=SOUND_FIELD_SOURCES.find(s=>s.id===SF.src);
  $('sfDelayOption').hidden=src.mode!=='volume';
  // 同步滑块位置（快捷按钮改变坐标时同步显示）
  const sy=$('sfY');
  sx.value=Math.round(SF.x*100); sy.value=Math.round(-SF.y*100);
  // 坐标文本
  const lr = Math.abs(SF.x)<0.08?'居中':(SF.x<0?'左 '+Math.round(-SF.x*100)+'%':'右 '+Math.round(SF.x*100)+'%');
  const fb = Math.abs(SF.y)<0.08?'居中':(SF.y<0?'后 '+Math.round(-SF.y*100)+'%':'前 '+Math.round(SF.y*100)+'%');
  $('sfPos').textContent=`左右 ${lr} · 前后 ${fb}`;
  $('sfXVal').textContent=lr;
  $('sfYVal').textContent=fb;
  $('sfSrcLbl').textContent = src.mode==='volume' ? src.name+' (各通道增益)'
                                                  : src.name+' (项'+src.l+'/'+src.r+')';
  // 各通道预览（只显示本车实际存在的通道）
  const w=sfMix(SF.x,SF.y);
  const box=$('sfWeights');
  if(!box.childElementCount){
    box.innerHTML=SF_CH.map(ch=>
      `<div class="sf-w"><span class="n">${OUT_NAMES[ch]}</span><div class="bar"><i id="sfw${ch}"></i></div><span class="v" id="sfv${ch}">–</span></div>`
    ).join('');
  }
  SF_CH.forEach(ch=>{
    const v=w[ch];
    const bar=$('sfw'+ch), val=$('sfv'+ch);
    if(src.mode==='volume'){
      // 全局视图：按声场权重缩放各通道基准增益，显示目标 dB（值/10）
      const pct = ch===4 ? (v.l+v.r) : (ch===0||ch===2 ? v.l : v.r);
      const g=Math.round((S.chGainBase[ch]||0)*pct/100);
      const base=S.chGainBase[ch]||0;
      if(bar) bar.style.width=(base>0?Math.round(g/base*100):0)+'%';
      if(val) val.textContent=(g/10).toFixed(1)+' dB';
    }else{
      // OTG蓝牙视图：已同步用设备实际混音值，未同步用算法预测值
      const lv=S.p.mix[ch][src.l], rv=S.p.mix[ch][src.r];
      const loaded=S.p.mixLoaded && lv!==undefined && rv!==undefined;
      const l=loaded?lv:v.l, r=loaded?rv:v.r;
      if(bar) bar.style.width=Math.round(Math.max(l,r))+'%';
      if(val) val.textContent=`L${l} · R${r}`;
    }
  });
  renderParamPanel(src,w);
}

// 全局声场参数面板：实时显示各通道增益/延时的基准→偏移→目标值，便于核对写入计算
function renderParamPanel(src,w){
  const box=$('sfParams'); if(!box) return;
  if(src.mode!=='volume'){ box.innerHTML=''; return; }
  if(!S.p.chBlockLoaded){
    box.innerHTML='<div class="ph">参数面板：请先连接并同步设备数据</div>';
    return;
  }
  const linkDelay=$('sfDelayLink').checked;
  const rows=SF_CH.map(ch=>{
    const pct = ch===4 ? (w[ch].l+w[ch].r) : (ch===0||ch===2 ? w[ch].l : w[ch].r);
    const gb=S.chGainBase[ch]||0;
    const g=clamp(Math.round(gb*pct/100),0,600);
    const db=S.chDelayBase[ch];
    const dly=linkDelay ? globalDelayTarget(ch,SF.x,SF.y) : le16(S.p.chBlock[ch].slice(4,6));
    const gc=g!==gb?'hi':'', dc=linkDelay && dly!==db?'hi':'';
    return `<div class="pr">
      <span class="pn">${OUT_NAMES[ch]}</span>
      <span class="pv">增 <b class="${gc}">${(gb/10).toFixed(1)}→${(g/10).toFixed(1)}</b> dB</span>
      <span class="pv">延 <b class="${dc}">${linkDelay?`${db}→${dly}`:dly}</b> 步</span>
    </div>`;
  }).join('');
  box.innerHTML=`<div class="ph">全局声场参数预览（拖动滑块实时更新，松手写入设备）</div>
    ${rows}
    <div class="note">48 步 = 1 ms ≈ 34.6 cm。${linkDelay?'增益和延时显示基准→目标，居中时恢复基准。':'延时显示当前缓存值，调节声场时保留该值。'}</div>`;
}

// 喇叭开关渲染：两排布局（上：前左/前中/前右，下：后左/后右）
function renderSpeakers(){
  const box=$('spkGrid'); if(!box) return;
  if(!box.childElementCount){
    const top=[0,4,1], bottom=[2,3];
    const icOn=`<svg class="ic ic-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 5 6 9H2v6h4l5 4V5z"/><path d="M15.5 8.5a5 5 0 0 1 0 7"/><path d="M18.5 5.5a9 9 0 0 1 0 13"/></svg>`;
    const icOff=`<svg class="ic ic-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 5 6 9H2v6h4l5 4V5z"/><path d="m17 9 5 6M22 9l-5 6"/></svg>`;
    const cell=ch=>`<button class="spk" data-ch="${ch}">${icOn}${icOff}<span>${SPK_SW.find(s=>s.ch===ch).name}</span></button>`;
    box.innerHTML=`<div class="spk-row">${top.map(cell).join('')}</div>
      <div class="spk-row">${bottom.map(cell).join('')}</div>`;
  }
  box.querySelectorAll('.spk').forEach(b=>{
    const ch=parseInt(b.dataset.ch,10);
    const on=S.p.chBlockLoaded ? (S.p.chBlock[ch][0]!==0) : true;
    b.classList.toggle('off',!on);
    b.classList.toggle('on',on);
  });
}

// ---------- 延时页面 ----------
// 设备 f699e 延时：48 步 = 1 ms；1 ms 声速约 34.6 cm（每步 ≈0.72 cm）
const DELAY_STEPS_PER_MS = 48;
const DELAY_CM_PER_STEP  = 34.6 / 48;
// 原厂延时界面点位：车头朝上，CH5 前中在车头正上方，CH1/2 前排两侧，CH3/4 后吧台两侧
const DELAY_SPOTS = [
  {ch:4, label:'CH-5', x:50, y:6,  side:'top'},   // 前中：车头正上方
  {ch:0, label:'CH-1', x:13, y:46, side:'left'},  // 前左：前排
  {ch:1, label:'CH-2', x:87, y:46, side:'right'}, // 前右：前排
  {ch:2, label:'CH-3', x:13, y:78, side:'left'},  // 后吧台左：后排
  {ch:3, label:'CH-4', x:87, y:78, side:'right'}, // 后吧台右：后排
];
let delayUnit='ms';
function fmtDelay(steps){
  const ms=steps/DELAY_STEPS_PER_MS;
  if(delayUnit==='cm') return (ms*34.6).toFixed(3);
  if(delayUnit==='in') return (ms*34.6/2.54).toFixed(3);
  return ms.toFixed(3);
}
function renderDelay(){
  const box=$('delayList'); if(!box) return;
  // 未连接/未读取时显示默认 0；设备读到值后 S.p.chBlock 更新，这里自动显示真实值
  box.innerHTML=DELAY_SPOTS.map(({ch,label,x,y,side})=>{
    const b=(S.p.chBlockLoaded && S.p.chBlock[ch]) || [1,0,0,0,0,0,0,0];
    const steps=(b[4]|(b[5]<<8))&0xffff;
    return `<div class="spk-point ${side}" style="left:${x}%;top:${y}%">
      <div class="spk-dot"></div>
      <div class="spk-val">${fmtDelay(steps)}</div>
      <div class="spk-ch">${label}</div>
    </div>`;
  }).join('');
}
async function readDelays(){
  if(!S.connected){ toast('请先连接设备'); return; }
  if(!showLoading('正在读取喇叭延时','正在读取通道参数，请稍候…')) return;
  let fail=0;
  try{
    // 读 EQ 整包(addr2=0)：report 解析会自动刷新 S.p.chBlock（payload offset 248..255）
    for(const ch of SF_CH){
      setLoadingMsg(`正在读取（${ch+1}/${SF_CH.length}）：${OUT_NAMES[ch]}`);
      const got=await sendWait(CMD_READ,TYPE_EQ,ch,0,[0,0,0,0,0,0,0,0],1200);
      if(got===false) fail++;
    }
    S.delayReadAt=Date.now();
    renderDelay();
    toast(fail?`读取完成，${fail} 个通道无应答`:'已读取各喇叭延时');
  }catch(err){ toast('读取失败: '+errText(err)); }
  finally{ hideLoading(); }
}
// 把 5 个喇叭的延时(f699e, chBlock[4..5])全部归零：只改这两字节，其余 6 字节保留设备原值
async function resetDelays(){
  if(!S.connected){ toast('请先连接设备'); return; }
  if(!S.p.chBlockLoaded){ toast('请先同步设备数据'); return; }
  if(delayReading || S.syncing){ toast('正在读取，请稍候'); return; }
  if(typeof sfWriting!=='undefined' && sfWriting){ toast('声场正在写入，请稍候'); return; }
  delayReading=true;
  const btn=$('btnDelayReset'); if(btn) btn.disabled=true;
  try{
    for(const {ch} of SPK_SW){
      const blk=S.p.chBlock[ch].slice();
      blk[4]=0; blk[5]=0;                       // 16位 little-endian 延时 = 0
      await send(CMD_WRITE,TYPE_EQ,ch,31,blk.map(u8));  // addr2=31 写整块8字节
      S.p.chBlock[ch]=blk;
      S.chDelayBase[ch]=0;                      // 同步基准也归零，避免全局声场再按旧值叠加
    }
    S.delayReadAt=Date.now();
    renderDelay(); renderSoundField();
    toast('已把 5 个喇叭延时归零');
  }catch(err){ toast('归零失败: '+errText(err)); }
  finally{ delayReading=false; if(btn) btn.disabled=false; }
}

// ---------- 渲染 ----------
function renderAll(){ renderHome();renderSources();renderSysParams();renderInputGain();renderSoundField();renderSpeakers();renderDelay(); }

function renderSources(){
  const s=$('sourceSelect');
  if(!s) return;
  if(!s.options.length){
    SELECT_SOURCES.forEach((n,i)=>{
      const o=document.createElement('option'); o.value=String(i); o.textContent=n;
      s.appendChild(o);
    });
    s.addEventListener('change',async()=>{
      if(!S.connected){ toast('请先连接设备'); s.value=String(S.p.srcMode); return; }
      const old=S.p.srcMode;
      S.p.srcMode=parseInt(s.value,10);
      try{ await write90(); }
      catch(e){ S.p.srcMode=old; s.value=String(old); toast('写入失败: '+errText(e)); }
    });
  }
  s.value=String(S.p.srcMode);
}

function sliderRows(containerId, names, values, onChange){
  const c=$(containerId);
  if(!c) return;
  if(!c.childElementCount){
    names.forEach((n,i)=>{
      const row=document.createElement('div'); row.className='slider-row';
      row.innerHTML=`<div class="slider-head"><span class="name">${n}</span><span class="val" id="${containerId}_v${i}">0</span></div>
        <input type="range" min="0" max="100" value="0" id="${containerId}_s${i}">`;
      c.appendChild(row);
      const sl=$(`${containerId}_s${i}`);
      sl.addEventListener('input',()=>{ $(`${containerId}_v${i}`).textContent=sl.value; });
      sl.addEventListener('change',()=>onChange(i,parseInt(sl.value)));
    });
  }
  names.forEach((n,i)=>{ const sl=$(`${containerId}_s${i}`); sl.value=values[i]; $(`${containerId}_v${i}`).textContent=values[i]; });
}

function renderInputVolume(){
  // 音源页的 6 路输入源音量，与"输出"页的输入源增益组共用 inGain 数据
  sliderRows('inputVolRows',INPUT_VOL_NAMES,S.p.inGain.slice(0,6),async(i,v)=>{
    if(!S.connected){toast('请先连接设备');return;}
    S.p.inGain[i]=v; try{await write92();}catch(e){toast('写入失败');}
  });
}
function renderOutputVol(){
  sliderRows('outputVolRows',OUT_NAMES,S.p.outVol,async(i,v)=>{
    if(!S.connected){toast('请先连接设备');return;}
    S.p.outVol[i]=v; try{await write91();}catch(e){toast('写入失败');}
  });
}
// 原厂音源音量：5 个音源，−/+ 步进1，滑块 0–100，写 0x92
function renderInputGain(){
  const box=$('srcVolRows'); if(!box) return;
  if(!box.childElementCount){
    SRC_VOL_NAMES.forEach((n,i)=>{
      const row=document.createElement('div'); row.className='srcv';
      row.innerHTML=`<span class="nm">${n}</span>
        <span class="mv" id="srcvMinus${i}">−</span>
        <input type="range" min="0" max="100" value="0" id="srcvRange${i}">
        <span class="mv" id="srcvPlus${i}">+</span>
        <span class="vv" id="srcvVal${i}">0</span>`;
      box.appendChild(row);
      const apply=async v=>{
        v=clamp(v,0,100);
        if(!S.connected){toast('请先连接设备');return;}
        S.p.inGain[i]=v;
        $('srcvRange'+i).value=v; $('srcvVal'+i).textContent=v;
        try{ await write92(); }catch(e){ toast('写入失败: '+errText(e)); }
      };
      $('srcvRange'+i).addEventListener('input',e=>$('srcvVal'+i).textContent=e.target.value);
      $('srcvRange'+i).addEventListener('change',e=>apply(parseInt(e.target.value,10)));
      $('srcvMinus'+i).onclick=()=>apply((S.p.inGain[i]||0)-1);
      $('srcvPlus'+i).onclick=()=>apply((S.p.inGain[i]||0)+1);
    });
  }
  SRC_VOL_NAMES.forEach((n,i)=>{
    const v=S.p.inGain[i]||0;
    $('srcvRange'+i).value=v; $('srcvVal'+i).textContent=v;
  });
}

function renderSysParams(){
  const c=$('masterBox');
  if(!c || !c.childElementCount){
    if(!c) return;
    c.innerHTML=`
      <div class="slider-row"><div class="slider-head"><h2><label for="ps_master">主音量</label></h2><span class="val" id="pv_master">0</span></div>
        <input type="range" id="ps_master" min="0" max="132" value="0"></div>`;
    $('ps_master').addEventListener('change',async e=>{
      const old=S.p.master; S.p.master=parseInt(e.target.value,10);
      if(S.connected){
        try{ await write90(); }
        catch(err){ S.p.master=old; $('ps_master').value=old; toast('写入失败: '+errText(err)); }
      }
    });
    $('ps_master').addEventListener('input',e=>$('pv_master').textContent=(parseInt(e.target.value,10)/2).toFixed(1));
  }
  $('ps_master').value=S.p.master; $('pv_master').textContent=(S.p.master/2).toFixed(1);
}

function renderToggles(){
  const sw=$('swBypass');
  if(sw) sw.classList.toggle('on', S.p.bypass===1);
  const mc=$('miscParams');
  if(!mc) return;
  if(!mc.childElementCount){
    mc.innerHTML=`
      <div class="slider-row"><div class="slider-head"><span class="name">声场模式</span><span class="val" id="pv_field">0</span></div>
        <input type="range" id="ps_field" min="0" max="100" value="0"></div>`;
    $('ps_field').addEventListener('input',e=>$('pv_field').textContent=e.target.value);
    $('ps_field').addEventListener('change',async e=>{S.p.soundField=parseInt(e.target.value);if(S.connected)try{await write97()}catch(err){}});
  }
  $('ps_field').value=S.p.soundField; $('pv_field').textContent=S.p.soundField;
}

function renderEqChips(){
  const c=$('eqChips');
  if(!c) return;  // EQ 界面已移除
  if(!c.childElementCount){
    CHANNELS.forEach((n,i)=>{
      const b=document.createElement('button'); b.className='chip'; b.textContent=n;
      b.onclick=()=>{S.ui.ch=i;renderEqChips();renderEq();updateEqInfo();};
      c.appendChild(b);
    });
  }
  Array.from(c.children).forEach((b,i)=>b.classList.toggle('active',S.ui.ch===i));
}

function renderEq(){
  const bars=$('eqBars'), labels=$('eqLabels');
  if(!bars || !labels) return;  // EQ 界面已移除，仅保留数据解析
  renderEqChips();
  if(!bars.childElementCount){
    for(let i=0;i<31;i++){
      const col=document.createElement('div'); col.className='eq-col'; col.dataset.i=i;
      col.innerHTML='<div class="bar"></div>';
      // 点击选择频段
      col.addEventListener('click',()=>{S.ui.band=i;renderEq();updateEqInfo();});
      // 拖拽调整增益
      let dragging=false,startY=0,startGain=400;
      col.addEventListener('pointerdown',ev=>{
        dragging=true;startY=ev.clientY;startGain=S.p.eq[S.ui.ch][i].gain;
        S.ui.band=i; col.setPointerCapture(ev.pointerId);
      });
      col.addEventListener('pointermove',ev=>{
        if(!dragging)return;
        const dy=startY-ev.clientY;
        const g=clamp(Math.round(startGain+dy*4),0,800);
        S.p.eq[S.ui.ch][i].gain=g;
        renderEq();updateEqInfo();
      });
      col.addEventListener('pointerup',async ev=>{ if(dragging){dragging=false;
        if(S.connected)try{await writeEqBand(S.ui.ch,i);}catch(e){}
      }});
      bars.appendChild(col);
      const lb=document.createElement('span'); lb.textContent=EQ_FREQ_LABELS[i]; labels.appendChild(lb);
    }
  }
  Array.from(bars.children).forEach((col,i)=>{
    const e=S.p.eq[S.ui.ch][i];
    const bar=col.firstElementChild;
    const ratio=clamp((e.gain-400)/400,-1,1);
    const h=Math.max(2,Math.abs(ratio)*90);
    bar.style.height=h+'px';
    bar.classList.toggle('neg',ratio<0);
    col.style.opacity = (i===S.ui.band)?'1':'0.78';
  });
}

function updateEqInfo(){
  const e=S.p.eq[S.ui.ch][S.ui.band];
  if(!$('eqBandIdx')) return;  // EQ 界面已移除
  $('eqBandIdx').textContent=S.ui.ch+1+' / '+(S.ui.band+1);
  $('eqFreq').textContent=e.freq;
  $('eqGain').textContent=(e.gain-400);
  $('eqQ').textContent=e.q;
  $('freqSlider').value=e.freq; $('freqVal').textContent=e.freq;
  $('gainSlider').value=e.gain; $('gainVal').textContent=(e.gain-400);
  $('qSlider').value=e.q; $('qVal').textContent=e.q;
}

// ---------- 事件绑定 ----------
$('homeGroups').addEventListener('click',e=>{
  const cell=e.target.closest('.preset[data-g]'); if(!cell)return;
  recallPreset(parseInt(cell.dataset.g,10));
});
$('btnConnect').onclick=()=>connect(false);
// 右上角状态点击：已连接时断开连接；未连接时直接打开蓝牙选择弹窗
$('statusChip').onclick=()=>{
  if(S.connected) { disconnect(); return; }
  connect(false);
};
$('btnShowAll').onclick=()=>connect(true);
$('btnDisconnect').onclick=disconnect;
$('btnRefresh').onclick=syncAll;
$('btnDelayRefresh').onclick=readDelays;
$('btnDelayReset').onclick=resetDelays;
$('delayUnitSeg').addEventListener('click',e=>{
  const b=e.target.closest('button[data-unit]'); if(!b) return;
  delayUnit=b.dataset.unit;
  $('delayUnitSeg').querySelectorAll('button').forEach(x=>x.classList.toggle('on',x===b));
  renderDelay();
});
// 快捷按钮和滑块共用一次读写流程，每次提交固定视图和坐标。
let sfWriteTimer=null;
const sfWriteNow=async(srcId,x,y)=>{
  clearTimeout(sfWriteTimer);
  if(!S.connected){ toast('请先连接设备'); return; }
  const src=SOUND_FIELD_SOURCES.find(s=>s.id===srcId);
  if(!showLoading('正在调节'+src.name+'声场','正在准备通道参数，请稍候…')) return;
  try{
    const vals=sfMix(x,y);
    if(src.mode==='volume') await applyGlobalVolume(vals,x,y,$('sfDelayLink').checked);
    else await applySoundField(src.l,src.r,vals);
  }catch(err){ toast('声场调节失败: '+errText(err)); }
  finally{ hideLoading(); }
};
// 保留触摸滑块的防抖，提交时使用触发该次更新的坐标。
const sfOnSlide=()=>{
  if(loadingOpen) return;
  SF.x=parseInt($('sfX').value,10)/100;
  SF.y=-parseInt($('sfY').value,10)/100;
  renderSoundField();
  const {src,x,y}=SF;
  clearTimeout(sfWriteTimer);
  sfWriteTimer=setTimeout(()=>sfWriteNow(src,x,y),300);
};
$('sfX').addEventListener('input',sfOnSlide);
$('sfY').addEventListener('input',sfOnSlide);
$('sfX').addEventListener('change',sfOnSlide);
$('sfY').addEventListener('change',sfOnSlide);
$('sfDelayLink').addEventListener('change',renderSoundField);
$('sfSrcBtns').addEventListener('click',e=>{
  const b=e.target.closest('.sf-src'); if(!b)return;
  if(SF.src===b.dataset.src) return;
  SF.src=b.dataset.src;  // 仅切换 tab，坐标用该源自己保存的值，不写设备
  renderSoundField();
});
$('sfQuick').addEventListener('click',e=>{
  const b=e.target.closest('button'); if(!b)return;
  SF.x=parseFloat(b.dataset.x); SF.y=parseFloat(b.dataset.y);
  document.querySelectorAll('#sfQuick button').forEach(x=>x.classList.toggle('on',x===b));
  renderSoundField();
  sfWriteNow(SF.src,SF.x,SF.y);
});
// 喇叭开关
$('spkGrid').addEventListener('click',async e=>{
  const b=e.target.closest('.spk'); if(!b)return;
  const ch=parseInt(b.dataset.ch,10);
  try{ await toggleSpeaker(ch); }
  catch(err){ toast('写入失败: '+errText(err)); }
});
// Tabs
$('tabs').addEventListener('click',e=>{
  const tab=e.target.closest('.tab'); if(!tab)return;
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  tab.classList.add('active');
  $('page-'+tab.dataset.page).classList.add('active');
  // 进入延时页时实时读取设备当前延时（只刷新显示，不改动声场基准）
  if(tab.dataset.page==='delay'){
    renderDelay();
    if(S.connected) readDelays();
  }
});

// 初始渲染
renderAll();
logLine('sys','DSP-F68 Web 调音台就绪');
