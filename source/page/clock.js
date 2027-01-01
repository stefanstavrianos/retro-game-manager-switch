// ---- clocks of games that this page has never seen --------------------------------
// The code that talks to the clock is run here against a pretend clock. What it does shows what it is for,
// so it does not matter who compiled it. It is then replaced by code that reads the time of the Switch.
const NOW=[0x27,0x11,0x23,0x02,0x19,0x45,0x38],STAMP=(t,g)=>[...t,g];
// Seiko S-3511A, the clock chip of Game Boy Advance cartridges, on the three pins of 0x080000C4
function chip(){const c={log:[],pins:0,dir:0};let n=0,cmd=0,out=[],out1=0;
  c.write=(a,v)=>{if(a===0xc6){c.dir=v;return}if(a!==0xc4)return;const was=c.pins;c.pins=v&7;if(!(v&4)){n=0;return}if(!(was&4)){n=0;cmd=0;out=[];return}if(!(v&1)||was&1)return;
    const bit=v>>1&1;if(n<8){cmd=cmd<<1|bit;if(++n===8){c.log.push(cmd);const k=cmd>>1&7;out=cmd>>4===6&&cmd&1?k===1?[0x40]:k===2?[...NOW.slice(0,4),NOW[4]|0x80,NOW[5],NOW[6]]:k===3?[NOW[4]|0x80,NOW[5],NOW[6]]:[]:[]}}
    else{const i=n-8;out1=(out[i>>3]??0xff)>>(i&7)&1;n++}};
  c.read=()=>c.dir&2?c.pins:c.pins&5|out1<<1;return c}
const BUF=0x02030000,STOP=0x0e000000;
// runs one Thumb function; gives back what it returned and what it changed in memory
function runThumb(rom,entry,chip){const r=new Uint32Array(16),ew=new Uint8Array(0x40000),iw=new Uint8Array(0x8000),touched=new Set;let N=0,Z=0,C=0,V=0,pc=entry,low=0x03007e00;const own=new Set,calls=[];
  r[0]=r[1]=r[2]=r[3]=BUF;r[13]=0x03007e00;r[14]=STOP|1;ew.fill(0xa5,BUF&0x3ffff,(BUF&0x3ffff)+32);
  const rd=(a,s)=>{const k=a>>>24;if((k===8||k===9)&&chip&&(a&0x1fffffe)>=0xc4&&(a&0x1fffffe)<=0xc8)return(a&0x1fffffe)===0xc4?chip.read():0;const m=k===2?ew:k===3?iw:k===8||k===9?rom:null;if(!m)return 0;a=k===2?a&0x3ffff:k===3?a&0x7fff:a&0x1ffffff;a&=-s;let v=0;for(let i=0;i<s;i++)v|=(m[a+i]||0)<<8*i;return v>>>0},
    wr=(a,v,s)=>{a=(a&-s)>>>0;const k=a>>>24;if(k===8||k===9){if(chip&&s>1)chip.write(a&0x1ffffff,v&0xffff);return}const m=k===2?ew:k===3?iw:null;if(!m)return;if(a<low||a>=0x03007e00)touched.add(a>>2);a&=k===2?0x3ffff:0x7fff;for(let i=0;i<s;i++)m[a+i]=v>>>8*i},
    nz=v=>{N=v>>>31;Z=+(v===0);return v},add=(a,b,c)=>{const t=a+b+c,v=t>>>0;C=+(t>0xffffffff);V=(~(a^b)&(a^v))>>>31;return nz(v)},sub=(a,b,c=1)=>add(a,~b>>>0,c),
    shift=(op,v,n)=>{if(!n)return nz(v);let o;if(op===0){C=n>32?0:n===32?v&1:v>>>32-n&1;o=n>31?0:v<<n>>>0}else if(op===1){C=n>32?0:n===32?v>>>31:v>>>n-1&1;o=n>31?0:v>>>n}else if(op===2){const k=Math.min(n,32);C=k===32?v>>>31:v>>>k-1&1;o=(k===32?v>>31:v>>k)>>>0}else{const k=n&31;o=k?(v>>>k|v<<32-k)>>>0:v;C=o>>>31}return nz(o)},
    cond=c=>[Z,!Z,C,!C,N,!N,V,!V,C&&!Z,!C||Z,N===V,N!==V,!Z&&N===V,Z||N!==V][c];
  for(let step=0;step<300000;step++){if(pc===STOP){const diff={};for(const w of touched){const a=w*4;if(a>=low&&a<0x03007e00&&a>=r[13]-0x1000&&a>>>24===3&&a>=0x03006e00)continue;for(let i=0;i<4;i++){const x=a+i,was=x>=BUF&&x<BUF+32?0xa5:0,v=rd(x,1);if(v!==was)diff[x]=v}}return{ret:r[0],diff,own}}
    if(pc>>>25!==4||(pc&0x1ffffff)>=rom.length)return null;while(calls.at(-1)===pc)calls.pop();if(!calls.length)own.add(pc&0x1ffffff);const h=rd(pc,2),at=pc;pc+=2;const d=h&7,s=h>>3&7,n=h>>6&7,i5=h>>6&31,R=h>>8&7,i8=h&255;r[15]=at+4;
    switch(h>>12){
      case 0:case 1:{const op=h>>11&3;if(op<3)r[d]=shift(op,r[s],op&&!i5?32:i5);else{const b=h&0x400?n:r[n];r[d]=h&0x200?sub(r[s],b):add(r[s],b,0)}break}
      case 2:case 3:{const op=h>>11&3;if(!op)r[R]=nz(i8);else if(op===1)sub(r[R],i8);else r[R]=op===2?add(r[R],i8,0):sub(r[R],i8);break}
      case 4:if(h&0x800){r[R]=rd((at+4&~3)+i8*4,4);break}
        if(h&0x400){const D=d|h>>4&8,S=h>>3&15,op=h>>8&3;if(op===3){if(!(r[S]&1))return null;const t=(r[S]&~1)>>>0;if(h&0x80)r[14]=at+3;pc=t}else if(op===1)sub(r[D],r[S]);else{const v=op?r[S]:r[D]+r[S];if(D===15)pc=(v&~1)>>>0;else r[D]=v}break}
        {const a=r[d],b=r[s];switch(h>>6&15){case 0:r[d]=nz((a&b)>>>0);break;case 1:r[d]=nz((a^b)>>>0);break;case 2:r[d]=shift(0,a,b&255);break;case 3:r[d]=shift(1,a,b&255);break;case 4:r[d]=shift(2,a,b&255);break;case 5:r[d]=add(a,b,C);break;case 6:r[d]=sub(a,b,C);break;case 7:r[d]=shift(3,a,b&255);break;case 8:nz((a&b)>>>0);break;case 9:r[d]=sub(0,b);break;case 10:sub(a,b);break;case 11:add(a,b,0);break;case 12:r[d]=nz((a|b)>>>0);break;case 13:r[d]=nz(Math.imul(a,b)>>>0);break;case 14:r[d]=nz((a&~b)>>>0);break;case 15:r[d]=nz(~b>>>0)}break}
      case 5:{const a=(r[s]+r[n])>>>0;switch(h>>9&7){case 0:wr(a,r[d],4);break;case 1:wr(a,r[d],2);break;case 2:wr(a,r[d],1);break;case 3:r[d]=rd(a,1)<<24>>24;break;case 4:r[d]=rd(a,4);break;case 5:r[d]=rd(a,2);break;case 6:r[d]=rd(a,1);break;case 7:r[d]=rd(a,2)<<16>>16}break}
      case 6:case 7:case 8:{const z=h>>12===6?4:h>>12===7?1:2,a=(r[s]+i5*z)>>>0;if(h&0x800)r[d]=rd(a,z);else wr(a,r[d],z);break}
      case 9:if(h&0x800)r[R]=rd(r[13]+i8*4,4);else wr(r[13]+i8*4,r[R],4);break;
      case 10:r[R]=(h&0x800?r[13]:at+4&~3)+i8*4;break;
      case 11:if((h&0xff00)===0xb000)r[13]+=(h&0x80?-4:4)*(h&127);else if((h&0xf600)===0xb400){const L=[];for(let i=0;i<8;i++)if(h>>i&1)L.push(i);if(h&0x800){for(const i of L){r[i]=rd(r[13],4);r[13]+=4}if(h&0x100){const t=rd(r[13],4);r[13]+=4;if(!(t&1))return null;pc=(t&~1)>>>0}}else{if(h&0x100)L.push(14);r[13]-=L.length*4;if(r[13]<0x03006000)return null;low=Math.min(low,r[13]);L.forEach((i,k)=>wr(r[13]+k*4,r[i],4))}}else return null;if(r[13]<low)low=r[13];break;
      case 12:{let a=r[R];for(let i=0;i<8;i++)if(h>>i&1){if(h&0x800)r[i]=rd(a,4);else wr(a,r[i],4);a+=4}if(!(h&0x800&&h>>R&1))r[R]=a;break}
      case 13:if(R===7&&(h>>8&15)===15||(h>>8&15)===14)return null;if(cond(h>>8&15))pc=(at+4+(i8<<24>>23))>>>0;break;
      case 14:if(h&0x800)return null;pc=(at+4+((h&0x7ff)<<21>>20))>>>0;break;
      case 15:{const g=rd(pc,2);if(h&0x800||(g&0xf800)!==0xf800)return null;r[14]=at+5;calls.push(at+4);pc=(at+4+((h&0x7ff)<<21>>9)+((g&0x7ff)<<1))>>>0}
    }}return null}
const half=(d,o)=>d[o]|d[o+1]<<8;
// Some hacks still carry the clock code but never use it. Follow the calls up, until something that is called from outside.
function inUse(d,first){const E=d.length&~3,calls=new Map,ptr=new Uint8Array(E>>1);
  for(let i=0;i<E;i+=4)if((d[i+3]&0xfe)===8&&d[i]&1){const t=(d[i]|d[i+1]<<8|d[i+2]<<16|(d[i+3]&1)<<24)-1;if(t<E)ptr[t>>1]=1}
  for(let p=0;p<E-2;p+=2)if((d[p+1]&0xf8)===0xf0&&(d[p+3]&0xf8)===0xf8){const t=p+4+((half(d,p)&0x7ff)<<21>>9)+((half(d,p+2)&0x7ff)<<1);if(t>=0&&t<E){const l=calls.get(t);l?l.push(p):calls.set(t,[p])}}
  const todo=[...first],seen=new Set(todo);while(todo.length&&seen.size<2000){const p=todo.shift();if(ptr[p>>1])return true;for(let q of calls.get(p)||[]){const from=q;while(q>=0&&from-q<0x4000&&!calls.has(q)&&d[q+1]!==0xb5)q-=2;if(q>=0&&from-q<0x4000&&!seen.has(q)){seen.add(q);todo.push(q)}}}return false}
function clockGba(src){const E=src.length&~3,uses=[];
  for(let i=0;i<E;i+=4)if(src[i+3]===8&&!src[i+2]&&!src[i+1]&&(src[i]===0xc4||src[i]===0xc6||src[i]===0xc8))for(let p=Math.max(0,i-1024)&~1;p<i;p+=2)if((src[p+1]&0xf8)===0x48&&(p+4&~3)+src[p]*4===i)uses.push(p);
  const named=(()=>{const s=[...'SIIRTC_V'].map(x=>x.charCodeAt());return seek(src,s,0,E).length>0})(),none={kind:named?'own':''};if(!uses.length)return none;
  const near=p=>uses.some(u=>u>=p&&u-p<0x400),lo=Math.min(...uses)-0x400,hi=Math.max(...uses)+0x400,start=new Set,called=new Set;
  for(let p=0;p<E-2;p+=2)if((src[p+1]&0xf8)===0xf0&&(src[p+3]&0xf8)===0xf8){const t=p+4+((half(src,p)&0x7ff)<<21>>9)+((half(src,p+2)&0x7ff)<<1);if(t>=lo&&t<=hi){start.add(t);called.add(t)}}
  for(const u of uses)for(let p=u;p>u-0x400&&p>=0;p-=2)if(src[p+1]===0xb5)start.add(p);
  for(const u of uses)for(let p=u;p<u+0x400;p+=2)if(src[p+1]===0xb5)start.add(p);
  const order=[...start].sort((a,b)=>a-b),found=[];
  for(const p of order){if(!near(p)||found.some(f=>f.own.has(p)))continue;const c=chip(),o=runThumb(src,0x08000000+p,c);if(!o||!c.log.length||!c.log.some(x=>x>>4===6))continue;
    const b={},other=Object.keys(o.diff).filter(a=>a<BUF||a>=BUF+32);for(const[a,v]of Object.entries(o.diff))if(a>=BUF&&a<BUF+32)b[a-BUF]=v;
    const next=order.find(x=>x>p&&!o.own.has(x))??Math.max(...o.own)+2,own=uses.some(u=>u>=p&&u<next);if(own)found.push({p,room:next-p,log:c.log,ret:o.ret&255,wide:o.ret,b,other:other.length,own:o.own,called:called.has(p)})}
  if(!found.length)return none;const no={kind:'chip'},is=(b,k,from,to)=>{for(let i=from;i<=to;i++)if((b[k+i-from]??0xa5)!==NOW[i])return false;return true};
  let full=false;for(const f of found){const n=Object.keys(f.b).length;if(f.other||f.wide>255)return no;if(!n){f.take=null;continue}
    const st=Object.entries(f.b).filter(([k,v])=>v===0x40&&f.log.includes(0x63)).map(([k])=>+k);f.status=st[0]??-1;const left=n-(st.length?1:0);
    if(left===7&&is(f.b,0,0,6)){f.take=[6,0,0];full||=f.called}else if(left===3&&is(f.b,4,4,6))f.take=[6,4,0];else if(left===3&&is(f.b,0,4,6))f.take=[6,4,4];else if(!left)f.take=null;else return no}
  if(!full||!inUse(src,found.filter(f=>f.take).map(f=>f.p)))return{kind:named?'own':''};
  // new bodies, then a place for the mailbox that the plugin fills with the time
  const code=(f,box)=>{const c=[];if(f.take){const[a,z,k]=f.take;c.push(0x4900,0x7c0a,0x00d2,0x3118,0x1889);if(k)c.push(0x3800|k);c.push(0x2200|a,0x5c8b,0x5483,0x3a01,0x2a00|z,0xdafa)}if(f.status>=0){if(f.take?.[2])return null;c.push(0x2340,0x7003|f.status<<6)}c.push(0x2000|f.ret,0x4770);
    if(f.take){if((f.p>>1)+c.length&1)c.push(0);c[0]|=(f.p+c.length*2-(f.p+4&~3))/4;return[...words(...c),...u32(0x08000000+box)]}return words(...c)};
  let box=-1;const size=f=>code(f,0)?.length;if(found.some(f=>!size(f)||f.room<size(f)))return no;
  for(const f of[...found].sort((a,b)=>b.room-a.room)){const o=f.p+size(f)+3&~3;if(o+40<=f.p+f.room){box=o;break}}
  if(box<0){let run=0;for(let i=E-1;i>0x200;i--){run=src[i]===0xff?run+1:0;if(run===0x400){box=i+0x200&~3;break}}if(box<0)return no}
  const d=src.slice();for(const f of found)d.set(code(f,box),f.p);d.set([...MAGIC,...Array(8).fill(0),...STAMP(NOW,0),...STAMP(NOW,0)],box);
  // the proof: without any clock chip, every function still does what it did
  for(const f of found){const o=runThumb(d,0x08000000+f.p,chip());if(!o||(o.ret&255)!==f.ret)return no;const b={};for(const[a,v]of Object.entries(o.diff))b[a-BUF]=v;if(JSON.stringify(b)!==JSON.stringify(f.b))return no}
  const slot=[0,1,1,6,0x12,0x34,0,0];d.set([...slot,...slot],box+24);return{kind:'chip',d,set:true}}

// Game Boy: the clock of an MBC3 cartridge is read through 4000 (08-0C) and A000
const BCLOCK={8:0x11,9:0x2b,10:0x13,11:0x55,12:1};
function runGb(rom,entry,fill){const ram=new Uint8Array(0x10000).fill(fill),log={r:[],w:[]},wrote=new Map;let a=0,f=0,b=0,c=0,d=0,e=0,h=0,l=0,sp=0xdff0,pc=entry,sel=0;
  const R=x=>{x&=0xffff;if(x<0x8000)return x<0x4000?rom[x]:rom[x]||0;if(x>=0xa000&&x<0xc000){if(BCLOCK[sel]!==undefined){log.r.push(sel);return BCLOCK[sel]}return 255}return ram[x]},W=(x,v)=>{x&=0xffff;v&=255;if(x<0x8000){if(x>=0x4000&&x<0x6000)sel=v;return}if(x>=0xa000&&x<0xc000){if(BCLOCK[sel]!==undefined)log.w.push(sel);return}if(x<0xdf00||x>0xdfff)wrote.set(x,v);ram[x]=v},
    get=i=>i===6?R(h<<8|l):[b,c,d,e,h,l,0,a][i],put=(i,v)=>{v&=255;i===0?b=v:i===1?c=v:i===2?d=v:i===3?e=v:i===4?h=v:i===5?l=v:i===6?W(h<<8|l,v):a=v},
    g2=i=>[b<<8|c,d<<8|e,h<<8|l,sp][i],p2=(i,v)=>{v&=0xffff;if(i===3){sp=v;return}const x=v>>8,y=v&255;i===0?(b=x,c=y):i===1?(d=x,e=y):(h=x,l=y)},F=(z,n,H,C)=>{f=(z?128:0)|(n?64:0)|(H?32:0)|(C?16:0)},Cy=()=>f>>4&1,
    alu=(op,v)=>{let t;switch(op){case 0:case 1:{const k=op?Cy():0;t=a+v+k;F(!(t&255),0,(a&15)+(v&15)+k>15,t>255);a=t&255;break}case 2:case 3:case 7:{const k=op===3?Cy():0;t=a-v-k;F(!(t&255),1,(a&15)-(v&15)-k<0,t<0);if(op!==7)a=t&255;break}case 4:a&=v;F(!a,0,1,0);break;case 5:a^=v;F(!a,0,0,0);break;case 6:a|=v;F(!a,0,0,0)}},
    push=v=>{sp-=2;ram[sp]=v&255;ram[sp+1]=v>>8},pop=()=>{const v=ram[sp]|ram[sp+1]<<8;sp+=2;return v},im=()=>R(pc++),i2=()=>{const x=im();return x|im()<<8},cc=i=>[!(f&128),f&128,!(f&16),f&16][i];
  push(0xfffe);const top=sp;
  for(let n=0;n<4000;n++){if(pc===0xfffe)return sp===top+2?{log,wrote,hl:!(h|l),de:!(d|e)}:null;if(pc>=0x4000)return null;const o=im(),y=o>>3&7,z=o&7,q=y>>1;
    if(o===0xcb){const k=im(),i=k&7,bit=k>>3&7;let v=get(i);switch(k>>6){case 1:f=f&16|32|(v>>bit&1?0:128);break;case 2:put(i,v&~(1<<bit));break;case 3:put(i,v|1<<bit);break;default:{let C=bit&1?v&1:v>>7;const old=Cy();v=[v<<1|v>>7,v>>1|v<<7,v<<1|old,v>>1|old<<7,v<<1,v>>1|v&128,(v&15)<<4|v>>4,v>>1][bit]&255;if(bit===6)C=0;F(!v,0,0,C);put(i,v)}}continue}
    if(o>=0x40&&o<0x80){if(o===0x76)return null;put(y,get(z));continue}if(o>=0x80&&o<0xc0){alu(y,get(z));continue}
    if(o<0x40)switch(z){case 0:if(o===0)break;if(o===8){const x=i2();W(x,sp);W(x+1,sp>>8);break}if(o===16)return null;{const r=im()<<24>>24;if(o===24||cc(y-4))pc=pc+r&0xffff;break}
      case 1:if(y&1){const v=g2(2)+g2(q);f=f&128|(v>65535?16:0);p2(2,v)}else p2(q,i2());break;
      case 2:{const x=q<2?g2(q):g2(2);if(y&1)a=R(x);else W(x,a);if(q===2)p2(2,x+1);if(q===3)p2(2,x-1);break}
      case 3:p2(q,g2(q)+(y&1?-1:1));break;case 4:{const v=get(y)+1&255;f=f&16|(v?0:128)|(v&15?0:32);put(y,v);break}case 5:{const v=get(y)-1&255;f=f&16|64|(v?0:128)|((v&15)===15?32:0);put(y,v);break}case 6:put(y,im());break;
      case 7:{const C=Cy();switch(y){case 0:a=(a<<1|a>>7)&255;F(0,0,0,a&1);break;case 1:F(0,0,0,a&1);a=(a>>1|a<<7)&255;break;case 2:F(0,0,0,a>>7);a=(a<<1|C)&255;break;case 3:F(0,0,0,a&1);a=a>>1|C<<7;break;case 4:return null;case 5:a^=255;f|=96;break;case 6:f=f&128|16;break;case 7:f=f&128|(C?0:16)}}}
    else switch(z){case 0:if(y<4){if(cc(y))pc=pop();break}if(o===0xe0){W(0xff00|im(),a);break}if(o===0xf0){a=R(0xff00|im());break}return null;
      case 1:if(!(y&1)){const v=pop();if(q===3){f=v&240;a=v>>8}else p2(q,v);break}if(o===0xc9){pc=pop();break}if(o===0xe9){pc=g2(2);break}return null;
      case 2:if(y<4){const x=i2();if(cc(y))pc=x;break}if(o===0xe2)W(0xff00|c,a);else if(o===0xea)W(i2(),a);else if(o===0xf2)a=R(0xff00|c);else a=R(i2());break;
      case 3:if(o===0xc3)pc=i2();else if(o!==0xf3&&o!==0xfb)return null;break;case 4:{if(y>3)return null;const x=i2();if(cc(y)){push(pc);pc=x}break}
      case 5:if(!(y&1))push(q===3?a<<8|f:g2(q));else if(o===0xcd){const x=i2();push(pc);pc=x}else return null;break;case 6:alu(y,im());break;case 7:push(pc);pc=y*8}
  }return null}
function clockGb(src){const t=src[0x147];if(t===0xfe||t===0xfd)return{kind:'chip'};if(t!==0x0f&&t!==0x10)return{kind:''};const no={kind:'chip'},gets=[],sets=[];
  for(let i=0x150;i<0x3ff0;i++)if(src[i]===0x3e&&(src[i+1]&15)===10&&src[i+2]===0xea&&src[i+4]<0x20){const o=runGb(src,i,0)||runGb(src,i,255);if(!o)continue;const r=new Set(o.log.r),w=new Set(o.log.w);if(r.size>=4&&!w.size)gets.push({i,o});else if(w.size>=4)sets.push(i)}
  if(gets.length!==1)return no;const{i,o}=gets[0],to={};for(const[x,v]of o.wrote){const k=Object.keys(BCLOCK).find(k=>BCLOCK[k]===v);if(!k||to[k])return no;to[k]=x}if(!to[8]||!to[9]||!to[10]||!to[11])return no;
  // how long is the code? up to the jump or return that ends it
  const len=p=>{const two=new Set([6,14,22,30,38,46,54,62,24,32,40,48,56,0xc6,0xce,0xd6,0xde,0xe6,0xee,0xf6,0xfe,0xe0,0xf0,0xcb,0x10,0xe8,0xf8]),three=new Set([1,17,33,49,8,0xc2,0xc3,0xca,0xd2,0xda,0xc4,0xcc,0xd4,0xdc,0xcd,0xea,0xfa]);let q=p,far=p;for(;q<p+200;){const c=src[q];if([0x18,0x20,0x28,0x30,0x38].includes(c))far=Math.max(far,q+2+(src[q+1]<<24>>24));q+=two.has(c)?2:three.has(c)?3:1;if((c===0xc9||c===0xc3||c===0x18)&&q>far)return q-p}return 0};
  const d=src.slice(),room=len(i),at=x=>x>=0xff00?[0xe0,x&255]:[0xea,x&255,x>>8],body=(box,conv)=>[...o.de?[0xd5]:[],...o.hl?[0xe5]:[],0xfa,box+16&255,box+16>>8,0x87,0x87,0x87,0xc6,box+28&255,0x6f,...box+28>>8===box+39>>8?[0x26,box+28>>8]:[0x3e,0,0xce,box+28>>8,0x67],...[10,9,8].flatMap(k=>[0xcd,conv&255,conv>>8,...at(to[k])]),0x7e,...at(to[11]),0xaf,...to[12]?at(to[12]):[],0xea,0,0,...o.hl?[0xe1]:[],...o.de?[0xd1]:[],0xc9],conv=hex('2a 5f e6f0 0f 57 0f 0f 92 83 c9');
  // conv turns BCD into a plain number: value - 6 x tens
  const free=[];for(const s of sets){const n=len(s);if(n){d[s]=0xc9;d.fill(0,s+1,s+n);free.push([s+1,n-1])}}
  const big=body(0,0).length;if(!room)return no;d.fill(0,i,i+room);const far=room<big;free.push(far?[i+3,room-3]:[i+big,room-big]);
  function spots(){for(let p=0x3fff,run=0;p>0x150;p--){if(src[p]===0||src[p]===0xff){run=src[p]===src[p+1]||!run?run+1:1}else run=0;if(run>=(p+run>=0x4000?20:64)&&src[p-1]!==src[p]){free.push([p+8,run-8]);run=0}}}
  const take=(n,step=1)=>{for(const z of free){const p=z[0]+step-1&-step,end=z[0]+z[1];if(p+n<=end){z[1]=end-p-n;z[0]=p+n;return p}}return-1};
  spots();const box=take(40,4),cv=take(conv.length),bd=far?take(big):i;if(box<0||cv<0||bd<0)return no;
  if(far)d.set([0xc3,bd&255,bd>>8],i);d.set(body(box,cv),bd);d.set(conv,cv);const n=[0x27,0x11,0x23,2,0x19,0x43,0x17,0x55];d.set([...MAGIC,...Array(8).fill(0),...n,...n],box);
  const p=runGb(d,i,0);if(!p||p.log.r.length||p.wrote.size<4||[8,9,10,11].some(k=>p.wrote.get(to[k])!==BCLOCK[k]))return no;
  const slot=[0,1,2,0,0x12,0x34,0,0];d.set([...slot,...slot],box+24);const sum=gbSum(d);d[0x14e]=sum>>8;d[0x14f]=sum&255;return{kind:'chip',d,set:true}}
// one answer for both: is there a clock, and what would the game look like with the one of the Switch?
function findClock(d,gba){const o=(gba?patchGba:patchGb)(d);if(o)return{kind:'chip',d:o};return(gba?clockGba:clockGb)(d)}
