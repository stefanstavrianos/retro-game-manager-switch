// ---- the apps and their games ---------------------------------------------
const CLASSICS=[['gb','Game Boy','0100C62011050000'],['gba','Game Boy Advance','010012F017576000'],['','NES','0100D870045B6000'],['','Super NES','01008D300C50C000'],['','Nintendo 64','0100C9A00ECE6000'],['','SEGA Genesis','0100B3C014BDA000']];
let lib=null,coverRun=0,ownCode=false;const covers=new Map;
const note=(m,bad)=>{$('libmsg').hidden=!m;$('libmsg').classList.toggle('bad',!!bad);$('libmsg').textContent=m||''};
const lockAll=on=>{busy=on;for(const b of['pick','again','usb','ftp','card'])$(b).disabled=on};
const plural=(n,w)=>n+' '+w+(n===1?'':'s');
// The list: titles/lclassics.titlesdb, or whatever file has that role after an update of the app.
async function readList(romfs){const file=['titles','lclassics.titlesdb'],h=await reach(romfs,file.join('/'));
  if(h){const raw=await bytes(h);try{const json=JSON.parse(new TextDecoder().decode(raw)),size=a=>Object.keys(dig(json,a)).length,at=lists(json).sort((a,b)=>size(b)-size(a))[0];if(at)return{raw,json,at,file}}catch{}}
  const m=await learn(romfs);return m?{raw:m.raw,json:m.json,at:m.at,file:m.file}:null}
const romOf=e=>strings(e).find(v=>partsOf(v)&&/\.(gba|gbc?|bin)$/i.test(v))||strings(e).find(v=>partsOf(v)&&!/\.(png|jpe?g)$/i.test(v))||'';
const titleOf=(e,c)=>Object.entries(e).find(([k,v])=>/title|name/i.test(k)&&!/sort|file/i.test(k)&&typeof v==='string'&&v&&v.trim()!=='ー'&&!v.startsWith('/')&&!v.includes(c))?.[1]||c;
const coverOf=e=>{const p=Object.entries(e).flatMap(([k,v])=>strings(v).map(x=>[k,x])).filter(([,v])=>partsOf(v)&&/\.(png|jpe?g)$/i.test(v));return(p.find(([k])=>/cover|front|box/i.test(k))||p[0])?.[1]||''};
const dataOf=key=>opt(async()=>{const dir=await(await contentsOf(root)).getDirectoryHandle(APPS[key].id);return{dir,romfs:await opt(()=>dir.getDirectoryHandle('romfs'))}});
// games of a list; "mine" have their own folder on the card, the others are inside the app
async function gamesOf(list,romfs){const folders=new Map,inside=async dir=>{if(!folders.has(dir)){const n=new Set,h=dir?await opt(()=>sub(romfs,dir)):romfs;if(h)for await(const x of h.values())if(x.kind==='directory')n.add(x.name.toLowerCase());folders.set(dir,n)}return folders.get(dir)};
  const out=[];for(const[key,e]of Object.entries(dig(list.json,list.at))){const rom=romOf(e);if(!rom)continue;const p=partsOf(rom),code=stemOf(rom),folder=p.at(-2);
    out.push({key,e,rom,code,title:titleOf(e,code),cover:coverOf(e),color:e.platform?e.platform==='CGB':/\.gbc$/i.test(rom),mine:!!folder&&(await inside(p.slice(0,-2).join('/'))).has(folder.toLowerCase())})}
  return out.sort((a,b)=>a.title.localeCompare(b.title))}

async function scan(){                  // after connecting: which apps are there?
  $('cave').hidden=$('grant').hidden=$('grantapp').hidden=true;lockAll(true);card(2,0,'Looking for your Classics apps…','');
  try{const c=await contentsOf(root);if(!c)return card(2,1,'This is not the Switch SD card','There is no atmosphere/contents folder in it. Choose the card itself, not a folder inside it.');
    const names=root.fs?.installed?await root.fs.installed().catch(()=>[]):[],has=(name,tid)=>names.some(n=>n.toUpperCase().includes(tid)||new RegExp('^'+({NES:'(Nintendo Entertainment System|NES)','Super NES':'(Super Nintendo Entertainment System|Super NES)','SEGA Genesis':'(SEGA Genesis|SEGA Mega Drive)'}[name]||name)+'\\W+(Nintendo Classics|Nintendo Switch Online)','i').test(n.replace(/[™®]/g,'').trim()));
    const cards=[];
    for(const[key,name,tid]of CLASSICS){const dir=await opt(()=>c.getDirectoryHandle(tid)),inst=has(name,tid);let line,open=!!key;
      if(key){const d=dir&&await dataOf(key),l=d?.romfs&&await readList(d.romfs);if(l){const g=await gamesOf(l,d.romfs),m=g.filter(x=>x.mine).length;line=plural(m,'game')+' of yours'+(g.length-m?', '+(g.length-m)+' built in':'')}
        else line=inst?'Installed. No games of yours yet.':'No games of yours on this card.'}
      else{if(!dir&&!inst)continue;line='This page cannot manage its games yet.'}
      const b=make('button',{type:'button',className:'app',disabled:!open},make('b',{textContent:name}),make('span',{textContent:line}));if(inst)b.append(make('small',{textContent:'Installed on this Switch'}));if(open)b.onclick=()=>openApp(key);cards.push(b)}
    $('apps').replaceChildren(...cards);$('appsnote').textContent=names.length?'':'The SD card does not say which apps are installed, only which have files of yours.';
    card(2);busy=false;to(6)}
  catch(e){card(2,1,...fail(e))}finally{lockAll(false)}}

async function openApp(key,msg=''){if(busy)return;busy=true;to(7);coverRun++;$('h7').textContent=APPS[key].name+' games';$('games').replaceChildren();$('builtin').replaceChildren();$('nolist').hidden=$('inapp').hidden=true;$('add').disabled=true;note('Reading the games…');
  try{root.fs?.cache.clear();const contents=await contentsOf(root),d=await dataOf(key),romfs=d?.romfs||null,list=romfs&&await readList(romfs);
    const ex=d&&await opt(()=>reach(d.dir,'exefs/subsdk9')),plugin=!ex?'none':sha1(await bytes(ex))===APPS[key].sha1?'ours':'other';
    const same=lib?.key===key;lib={key,contents,dir:d?.dir||null,romfs,list,plugin,games:list?await gamesOf(list,romfs):[],fresh:false,texts:null};if(!same){appList=null;$('appmsg').textContent='';$('find').value=''}
    game={name:'',app:key,color:'#5a6ea8',info:{}};hadPlugin=plugin==='ours';showGames();note(msg)}
  catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false;$('add').disabled=!lib||lib.key!==key||!(lib.list||appList||lib.fresh)}
  loadCovers()}
function showGames(){const q=$('find').value.trim().toLowerCase(),fit=lib.games.filter(x=>(x.title+' '+x.code).toLowerCase().includes(q)),mine=fit.filter(x=>x.mine),own=lib.games.filter(x=>x.mine).length,inside=fit.filter(x=>!x.mine);
  const tile=x=>{const img=make('img',{alt:'',decoding:'async'}),b=make('button',{type:'button',className:'game'},make('span',{className:'pic'},make('i',{textContent:x.title.slice(0,1)}),img),make('b',{textContent:x.title}),make('small',{textContent:x.code+(lib.key==='gb'?x.color?' · GBC':' · GB':'')}));img.hidden=true;x.img=img;const u=covers.get(lib.key+x.code);if(u){img.src=u;img.hidden=false}b.onclick=()=>edit(x);return b};
  $('games').replaceChildren(...mine.map(tile));$('builtin').replaceChildren(...inside.map(x=>{const b=make('button',{type:'button',className:'line',textContent:x.title});b.onclick=()=>edit(x);return b}));
  $('inapp').hidden=!inside.length;$('inapp').querySelector('summary').textContent=plural(inside.length,'game')+' built into the app';
  $('find').hidden=lib.games.length<8;$('nolist').hidden=!!(lib.list||appList||lib.fresh);$('empty').hidden=!!own&&!!mine.length||!$('nolist').hidden;$('empty').textContent=own?'No game of yours matches.':'No games of yours here yet. Add the first one.'}
$('find').oninput=showGames;
async function loadCovers(){const run=++coverRun;for(const x of lib?.games||[]){const k=lib.key+x.code;if(!x.mine||!x.cover||covers.has(k))continue;
    try{const f=await openAt(lib.romfs,x.cover);if(run!==coverRun)return;if(!f)continue;const b=await bytes(f);covers.set(k,URL.createObjectURL(new Blob([b])));if(x.img){x.img.src=covers.get(k);x.img.hidden=false}if(run!==coverRun)return}catch{if(run!==coverRun)return}}}
$('fresh').onclick=()=>{if(busy)return;lib.fresh=true;showGames();$('add').disabled=false;note('New list ready. It is written to the card with your first game.')};
$('appfiles').onclick=async()=>{if(busy)return;let h;try{h=await readFolder()}catch(e){if(e.name!=='AbortError')$('appmsg').textContent=fail(e)[1];return}
  busy=true;$('appmsg').textContent='Looking for a game to learn from…';
  try{appList=await learnFromApp(h);if(appList){showGames();$('add').disabled=false;note('Learned the format from '+appList.old+', with '+plural(Object.keys(dig(appList.json,appList.at)).length,'game')+' in the list. Now add a game.')}else $('appmsg').textContent='No '+APPS[lib.key].name+' game was found in this folder. Choose the RomFS of that app.'}
  catch(e){$('appmsg').textContent=fail(e)[1]}finally{busy=false}};
$('toapps').onclick=()=>{if(!busy){coverRun++;scan()}};$('leave').onclick=async()=>{if(busy)return;await closeLink();card(2);to(2)};

// ---- descriptions: one text per game and language, outside the list ----------
const aboutKey=c=>'META_TITLE_COMMENT_'+c.replace(/-/g,'_');
async function loadTexts(){if(lib.texts)return;lib.texts=[];const d=lib.romfs&&await opt(()=>sub(lib.romfs,'bootapp/resources/strings'));if(!d)return;
  for await(const l of d.values()){if(l.kind!=='directory')continue;const f=await opt(()=>l.getFileHandle('strings.lng'));if(!f)continue;const raw=await bytes(f);try{const json=JSON.parse(new TextDecoder().decode(raw));if(json?.strings&&typeof json.strings==='object')lib.texts.push({lang:l.name,path:'bootapp/resources/strings/'+l.name+'/strings.lng',raw,json})}catch{}}}
const readAbout=c=>{const t=lib.texts.find(x=>/^en/i.test(x.lang)&&x.json.strings[aboutKey(c)])||lib.texts.find(x=>x.json.strings[aboutKey(c)]);return String(t?.json.strings[aboutKey(c)]||'').split(/\n\s*\n/).map(p=>p.replace(/\s*\n\s*/g,' ').trim()).filter(Boolean).join('\n\n')};
// the app does not break lines by itself
const wrapAbout=t=>t.trim().split(/\n/).map(p=>{const out=[''];for(const w of p.split(/\s+/)){const l=out.at(-1);if(l&&(l+' '+w).length>48)out.push(w);else out[out.length-1]=l?l+' '+w:w}return out.join('\n')}).join('\n');
function textFiles(p){const was=aboutKey(p.old),now=p.del?null:aboutKey(p.stem),out=[];for(const t of lib.texts||[]){const s={...t.json.strings},kept=p.edit||p.drop||p.del?s[was]:undefined;if(now!==was&&(p.drop||p.del))delete s[was];
    if(p.about!==p.aboutWas){if(now){if(p.about)s[now]=wrapAbout(p.about);else delete s[now]}}else if(now&&now!==was&&kept!==undefined)s[now]=kept;
    const x=JSON.stringify({...t.json,strings:s});if(x!==JSON.stringify(t.json))out.push([t.path,new TextEncoder().encode(x)])}return out}

// ---- one game: change or delete ------------------------------------------------
async function edit(x){if(busy)return;busy=true;coverRun++;note('Reading '+x.title+'…');const L=lib;
  try{original=null;found=[];hackName=x.title;ownCode=false;game={name:x.title,app:L.key,color:'#5a6ea8',info:{}};
    const f=x.mine?await openAt(L.romfs,x.rom):null;patched=f?await bytes(f):new Uint8Array(0);code=L.key==='gba'?text(patched,0xac,4):text(patched,0x13f,4);
    const m=f&&await study(x.e,L.romfs)||{from:x.e,rom:x.rom,old:x.code,pics:[]};
    plan={...L.list,before:L.list.raw,contents:L.contents,dir:L.dir,romfs:L.romfs,made:[],moved:[],...m,edit:true,key:x.key,builtin:!f,title:x.title,clock:!!f&&hasMagic(patched)};
    await loadTexts();shots=[];stopEmu();if(f)takeShots(patched);await details();note('')}
  catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false}}
function afterDetails(){const p=plan;p.about=p.aboutWas=p.edit||p.drop?readAbout(p.old):'';
  $('about').value=p.about;$('aboutbox').hidden=!lib.texts?.length;$('artbox').hidden=!p.slots.length;$('romfacts').hidden=!patched.length;
  $('lead').textContent=p.builtin?'This game is inside the app. You can change what the list says about it.':p.edit?'Change anything you like, then save.':'Filled in from your ROM. Change anything you like.'+(p.noDate?' The release date is not in the ROM, so check it.':'');
  $('clockline').hidden=!p.clock&&!p.clash;$('clockline').textContent=p.clock?'Its clock follows the Switch.':p.clash?'Another mod uses the place of the clock plugin, so the game is added without the clock patch.':'';
  $('del').hidden=!p.edit;$('del').textContent=p.builtin?'Hide from the app':'Delete game';$('same').textContent='';$('back2').onclick=()=>{if(!busy){stopEmu();p.edit?backToGames():to(1)}}}
$('about').oninput=e=>{plan.about=e.target.value.trim()};
const backToGames=()=>{to(7);showGames();loadCovers()};
const changed=p=>p.del||p.code||p.drop||p.romPath!==p.rom||JSON.stringify(p.entry)!==JSON.stringify(p.from)||p.slots.some(s=>s.pick!=='keep'||s.fill)||p.about!==p.aboutWas;
$('next').onclick=()=>{if(busy)return;if(!changed(plan)){$('same').textContent='You have not changed anything yet.';return}plan.del=false;prepare();to(4)};
$('del').onclick=()=>{if(busy)return;plan.del=true;prepare();to(4)};

// ---- step 1: a ROM from this computer ---------------------------------------------
const cleanName=f=>{let n=f.replace(/\.[^.]*$/,'').replace(/_/g,' ').replace(/\s*[([][^)\]]*[)\]]/g,'').trim();const m=/^(.*?), (The|A|An)( - .*)?$/.exec(n);if(m)n=m[2]+' '+m[1]+(m[3]||'');return n.replace(/ - /g,': ').slice(0,80)||'New game'};
function templateOf(key){const c='X-XXXX_e',f='/titles/'+c+'/'+c,none='None',e={code:c,copyright:'',cover:f+'.png',details_screen:f+'-details.png',lcla6_release_date:'2001-01-01',players_count:1,publisher:'Maker',release_date:'2001-01-01',rewind_interval:1.5,rom:f+(key==='gba'?'.gba':'.gbc'),save_count:1,simultaneous:false,sort_publisher:'maker',sort_title:'x',title:'X',title_ko:'X',volume:1,...key==='gba'?{fadein:[3,0],title_zhHans:'ー',title_zhHant:'ー'}:{'DMG_MGB-Default':none,'DMG_MGB-Nostalgic':none,'CGB-Default':none,'CGB-Nostalgic':none,platform:'CGB'}};
  const old=key==='gba'?'A-XXXX_e':'C-XXXX_e';return{from:mapText(e,v=>v.split(c).join(old)),old,rom:e.rom.split(c).join(old),pics:[{path:e.cover.split(c).join(old),w:512,h:512},{path:e.details_screen.split(c).join(old),w:400,h:300}]}}
async function planNew(){const L=lib;let p=L.fresh&&!L.list?null:await planAdd(L.contents,L.dir,L.romfs);if(p)return p;
  const standard=!L.list||L.list.file.join('/')==='titles/lclassics.titlesdb'&&Object.values(dig(L.list.json,L.list.at)).every(e=>e.code&&e.rom&&e.cover);if(!standard)return{stop:'The list of this app has a shape that this page does not know. Use the app’s own files.'};
  p={json:{titles:{}},at:['titles'],file:['titles','lclassics.titlesdb'],before:null,...L.list,...templateOf(L.key),contents:L.contents,dir:L.dir,romfs:L.romfs,made:[],moved:[]};if(L.list)p.before=L.list.raw;
  p.code=await freeCode(p,L.romfs);return p.code?p:{stop:'Every code for this game is already used.'}}
async function check(file){
  if(!file||busy||step!==1)return;const no=(m,n)=>card(1,1,m,n);$('drop').style.removeProperty('--cart');original=patched=null;found=[];
  if(file.size>33554432)return no('This file is too big','A Game Boy ROM is at most 32 MB.');
  busy=true;card(1,0,'Checking the game…',file.name);await pause(30);
  try{let d=new Uint8Array(await file.arrayBuffer());const L=lib;
    if(d[0]===0x50&&d[1]===0x4b||d[0]===0x37&&d[1]===0x7a||d[0]===0x52&&d[1]===0x61)return no('This is a compressed file','Extract it first and choose the ROM file inside.');
    const gba=d.length>192&&d[0xb2]===0x96,isGb=!gba&&d.length>=32768&&d[0x104]===0xce&&d[0x105]===0xed;
    if(!gba&&!isGb)return no('This is not a Game Boy ROM','Choose a .gba, .gbc or .gb file.');
    if((gba?'gba':'gb')!==L.key)return no('This is a '+(gba?'Game Boy Advance':'Game Boy')+' game','You are in the '+APPS[L.key].name+' app. Go back and open the other app first.');
    id=gba?text(d,0xac,4):text(d,0x134,15);code=gba?id:d[0x143]&0x80?text(d,0x13f,4):'';
    if(d.length&d.length-1){let n=32768;while(n<d.length)n*=2;const x=new Uint8Array(n);x.set(d);d=x}   // the app wants a full cartridge size
    const h=sha1(d),g=GAMES.find(g=>(g.app==='gba')===gba&&id.startsWith(g.match)),good=ORIGINALS.has(h),ready=hasMagic(d),base=Object.keys(TESTED).find(k=>TESTED[k]===h)||h;let o=null;
    if(g&&!ready){o=(gba?patchGba:patchGb)(d);if(o&&TESTED[h]&&TESTED[h]!==sha1(o))o=null}
    const known=g&&(ORIGINALS.has(base)||good),maker=gba?text(d,0xb0,2):d[0x14b]===0x33?text(d,0x144,2):d[0x14b]===1?'01':'';
    hackName=known?'Pokémon '+g.name+' Version':HACKS[base]||cleanName(file.name);ownCode=!!known||/^[A-Z0-9]{4}$/.test(code)&&!/^(BPR|BPG|BPE|AXV|AXP|BYT|AAU|AAX)/.test(code);
    game={name:known?g.name:hackName,app:L.key,color:g?.color||'#5a6ea8',info:known?g.info:{date:'2001-01-01',players:1,copyright:'',publisher:maker==='01'||g?'Nintendo':'',saves:1}};if(g)$('drop').style.setProperty('--cart',g.color);
    const clash=!!o&&L.plugin==='other',clock=ready||!!o&&!clash;patched=clock&&o?o:d;fromHash=h;toHash=sha1(patched);
    const twin=L.games.find(x=>x.title.toLowerCase()===hackName.toLowerCase());
    card(1,0,hackName+(clock?' found. Its clock will follow the Switch':' found'),twin?'A game with this name is already in the app. This one is added next to it.':'');
    shots=[];takeShots(patched);const p=await planNew();if(p.stop)return no('The game cannot be added',p.stop);
    plan=Object.assign(p,{edit:false,clock,clash,noDate:!known,title:hackName});await loadTexts();await pause(700);await details()}
  catch(e){no('The game could not be read',e.message||'Try choosing it again.')}finally{busy=false}}
$('file').onchange=e=>{const f=e.target.files[0];check(f);e.target.value=''};
$('add').onclick=()=>{if(busy||!lib)return;coverRun++;card(1);$('drop').style.removeProperty('--cart');to(1)};
$('back1').onclick=()=>{if(!busy){stopEmu();backToGames()}};
for(const t of['dragenter','dragover'])addEventListener(t,e=>{e.preventDefault();if(step===1)$('drop').classList.add('over')});
addEventListener('dragleave',e=>{if(!e.relatedTarget)$('drop').classList.remove('over')});
addEventListener('drop',e=>{e.preventDefault();$('drop').classList.remove('over');check(e.dataTransfer.files[0])});
