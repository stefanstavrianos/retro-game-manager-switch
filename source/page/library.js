// ---- the apps and their games ---------------------------------------------
const CLASSICS=[['gb','Game Boy','0100C62011050000'],['gba','Game Boy Advance','010012F017576000'],['','NES','0100D870045B6000'],['','Super NES','01008D300C50C000'],['','Nintendo 64','0100C9A00ECE6000'],['','SEGA Genesis','0100B3C014BDA000']];
let lib=null,coverRun=0,ownCode=false,show='all',picked=null;const covers=new Map,dumps={};   // dumps: the app's own files, if they were chosen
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
    out.push({key,e,rom,code,title:titleOf(e,code),cover:coverOf(e),color:e.platform?e.platform==='CGB':/\.gbc$/i.test(rom),mine:!!folder&&!!romfs&&(await inside(p.slice(0,-2).join('/'))).has(folder.toLowerCase())&&!!await reach(romfs,rom)})}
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

// Hidden: games taken out of the list. Their entries wait in a small file in the app's folder on the card.
const BIN='retro-game-manager-hidden.json',regionOf=c=>{const x=/_([a-z])$/.exec(c)?.[1];return{e:'US',p:'EU',j:'JP'}[x]||x?.toUpperCase()||''};
async function readBin(dir){const f=dir&&await opt(()=>dir.getFileHandle(BIN));if(!f)return[];try{const j=JSON.parse(new TextDecoder().decode(await bytes(f)));return Array.isArray(j.games)?j.games.filter(g=>g?.entry&&romOf(g.entry)):[]}catch{return[]}}
const asList=pairs=>({json:{g:Object.fromEntries(pairs)},at:['g']});
async function findHidden(){const L=lib,have=new Set(L.games.map(x=>x.code)),own=dumps[L.key];
  let out=(await gamesOf(asList(L.bin.map(g=>[g.key,g.entry])),L.romfs)).filter(x=>!have.has(x.code)&&(x.mine||!L.bin.find(g=>g.entry===x.e)?.mine));
  if(own&&!own.learned&&L.list){const seen=new Set(out.map(x=>x.code));out.push(...(await gamesOf(own.list,null)).filter(x=>!have.has(x.code)&&!seen.has(x.code)))}
  L.hidden=out.map(x=>({...x,key:isNaN(x.key)?x.key:x.code,hidden:true})).sort((a,b)=>a.title.localeCompare(b.title))}
async function openApp(key,msg=''){if(busy)return;busy=true;to(7);coverRun++;$('h7').textContent=APPS[key].name+' games';$('games').replaceChildren();$('nolist').hidden=$('tools').hidden=true;picked=null;$('add').disabled=true;note('Reading the games…');
  try{root.fs?.cache.clear();const contents=await contentsOf(root),d=await dataOf(key),romfs=d?.romfs||null,list=romfs&&await readList(romfs);
    const ex=d&&await opt(()=>reach(d.dir,'exefs/subsdk9')),plugin=!ex?'none':sha1(await bytes(ex))===APPS[key].sha1?'ours':'other';
    const same=lib?.key===key;lib={key,contents,dir:d?.dir||null,romfs,list,plugin,games:list?await gamesOf(list,romfs):[],fresh:false,texts:null};if(!same){appList=null;$('appmsg').textContent='';$('find').value='';show='all'}if(!list&&dumps[key])await useDump(dumps[key]);lib.bin=await readBin(lib.dir);await findHidden();if(show==='hidden'&&!lib.hidden.length)show='all'
    game={name:'',app:key,color:'#5a6ea8',info:{}};hadPlugin=plugin==='ours';showGames();note(msg)}
  catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false;$('add').disabled=!lib||lib.key!==key||!(lib.list||appList||lib.fresh)}
  loadCovers()}
// Ticking the circle of a game starts choosing. Shift chooses everything from the last one to this one.
let quick=false,lastTile=null;
function choose(b,range){const tiles=[...$('games').children],on=!picked.has(b.game),from=tiles.indexOf(lastTile),to=tiles.indexOf(b);for(const t of range&&from>=0?tiles.slice(Math.min(from,to),Math.max(from,to)+1):[b]){on?picked.add(t.game):picked.delete(t.game);t.setAttribute('aria-pressed',on)}
  lastTile=b;if(quick&&!picked.size&&show!=='hidden'){picked=null;for(const t of tiles)t.removeAttribute('aria-pressed')}showPicked()}
function showGames(){const q=$('find').value.trim().toLowerCase(),all=lib.games,hid=lib.hidden,mine=all.filter(x=>x.mine).length,fit=(show==='hidden'?hid:all).filter(x=>(x.title+' '+x.code).toLowerCase().includes(q)&&(show==='all'||show==='hidden'||x.mine===(show==='mine')));
  const tile=x=>{const img=make('img',{alt:'',decoding:'async',loading:'lazy'}),b=make('button',{type:'button',className:'game'},make('span',{className:'pic'},make('i',{textContent:x.title.slice(0,1)}),img,...regionOf(x.code)?[make('em',{textContent:regionOf(x.code),title:'Region'})]:[]),make('b',{textContent:x.title}),make('small',{textContent:x.code+(lib.key==='gb'?x.color?' · GBC':' · GB':'')}));img.hidden=true;x.img=img;const u=covers.get(lib.key+x.code)||boxes.get(lib.key+x.code);if(u)showPic(img,u)
    if(!x.mine)b.append(make('small',{className:'tag',textContent:'Built in'}));if(picked)b.setAttribute('aria-pressed',picked.has(x));b.game=x;
    const tick=make('span',{className:'tick',title:'Select'});tick.onclick=e=>{if(picked||busy)return;e.stopPropagation();picked=new Set;quick=true;for(const t of $('games').children)t.setAttribute('aria-pressed',false);choose(b,false)};b.append(tick);
    b.onclick=e=>picked?choose(b,e.shiftKey):edit(x);return b};
  if(show==='hidden'&&!picked)picked=new Set;$('games').replaceChildren(...fit.map(tile));$('find').hidden=all.length+hid.length<8;$('tools').hidden=!all.length&&!hid.length;
  for(const[k,n,t]of[['all',all.length,'All'],['mine',mine,'Yours'],['built',all.length-mine,'Built in'],['hidden',hid.length,'Hidden']]){$('f-'+k).textContent=t+' ('+n+')';$('f-'+k).setAttribute('aria-pressed',show===k)}
  $('nolist').hidden=!!(lib.list||appList||lib.fresh);$('restore').hidden=!lib.list;$('empty').hidden=!!fit.length||!$('nolist').hidden;$('empty').textContent=show==='hidden'&&!hid.length?'Nothing is hidden. Games that you delete come here.':all.length?'No game matches.':'No games here yet. Add the first one.';showPicked()}
function showPicked(){const bin=show==='hidden';$('add').hidden=$('select').hidden=!!picked&&!bin;$('select').hidden||=bin;$('picked').hidden=!picked||bin&&!lib.hidden.length;if(!picked)return;const n=picked.size;$('unpick').hidden=bin;$('unhide').hidden=!bin;$('unhide').disabled=!n;$('renew').hidden=bin;$('renew').disabled=!n;$('delmany').className=bin?'plain':'';$('delmany').textContent=bin?'Delete for good':'Delete';$('delmany').hidden=bin&&n>0&&![...picked].some(x=>x.mine);$('pickn').textContent=n?plural(n,'game')+' selected':'Choose the games';$('delmany').disabled=!n;$('pickall').textContent=n&&n===$('games').children.length?'Select none':'Select all'}
for(const k of['all','mine','built','hidden'])$('f-'+k).onclick=()=>{if(busy)return;const was=show;show=k;if(was==='hidden')picked=null;if(picked)picked.clear();showGames();loadCovers()};
$('select').onclick=()=>{if(!busy){picked=new Set;quick=false;showGames()}};$('unpick').onclick=()=>{picked=null;showGames()};
$('pickall').onclick=()=>{const tiles=[...$('games').children],all=tiles.every(t=>t.getAttribute('aria-pressed')==='true');for(const t of tiles)if((t.getAttribute('aria-pressed')==='true')===all)t.click()};
// several games, or one: deleting works the same way
const leaving=x=>({key:x.key,title:x.title,old:x.code,rom:x.rom,mine:x.mine,paths:[x.rom,...strings(x.e).filter(v=>partsOf(v)&&/\.(png|jpe?g)$/i.test(v))]});
const basePlan=()=>{const L=lib;game={name:'',app:L.key,color:'#5a6ea8',info:{}};return{json:{titles:{}},at:['titles'],file:['titles','lclassics.titlesdb'],...L.list,before:L.list?.raw||null,contents:L.contents,dir:L.dir,romfs:L.romfs,slots:[],pics:[]}};
function deleteGames(xs,purge=false){plan={...basePlan(),del:!purge,purge,many:xs.map(leaving),title:xs.length>1?plural(xs.length,'game'):xs[0].title,old:xs[0].code,stem:xs[0].code,rom:xs[0].rom,entries:xs.map(x=>({key:String(isNaN(x.key)?x.key:x.code),mine:x.mine,entry:x.e}))}}
// The app keeps two dates: when the game came out, and when it joined the app (lcla6_release_date). The newest of the second kind are its new games.
const joined=e=>Object.keys(e).find(k=>/lcla.*date/i.test(k))||'lcla6_release_date';
function newest(list){const d=new Date,now=[d.getFullYear(),d.getMonth()+1,d.getDate()].map(x=>String(x).padStart(2,'0')).join('-');return Object.values(list?dig(list.json,list.at):{}).map(e=>e?.[joined(e||{})]).filter(x=>/^\d{4}-\d\d-\d\d$/.test(x)).concat(now).sort().at(-1)}
$('renew').onclick=()=>{if(busy||!picked?.size)return;coverRun++;const xs=[...picked],day=newest(lib.list);plan={...basePlan(),renew:true,back:xs.map(x=>[x.key,{...x.e,[joined(x.e)]:day}]),codes:[],title:xs.length>1?plural(xs.length,'game'):xs[0].title,old:'',stem:'',rom:xs[0].rom};prepare();to(4)};
$('unhide').onclick=()=>{if(busy||!picked?.size)return;coverRun++;const xs=[...picked];plan={...basePlan(),back:xs.map(x=>[x.key,x.e]),codes:xs.map(x=>x.code),title:xs.length>1?plural(xs.length,'game'):xs[0].title,old:'',stem:'',rom:xs[0].rom};prepare();to(4)};
$('delmany').onclick=async()=>{if(busy||!picked?.size)return;coverRun++;busy=true;try{await loadTexts();const bin=show==='hidden',xs=[...picked];deleteGames(bin?xs.filter(x=>x.mine):xs,bin);prepare();to(4)}catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false}};
$('find').oninput=showGames;
async function loadCovers(){const run=++coverRun,key=lib?.key,own=dumps[key];for(const x of [...show==='hidden'?lib?.hidden||[]:lib?.games||[]].sort((a,b)=>b.mine-a.mine)){const k=key+x.code;if(covers.has(k)||!x.cover&&x.mine)continue;
    try{const dir=partsOf(x.cover).slice(0,-1).join('/');let f=!x.cover?null:x.mine||lib.romfs&&await opt(()=>sub(lib.romfs,dir))?await openAt(lib.romfs,x.cover):null;if(!f&&own&&x.cover)f=await openAt(own.romfs,x.cover);if(run!==coverRun)return;if(!f){const u=x.mine?'':await findBox(x,key);if(run!==coverRun)return;if(u&&x.img&&x.img.src!==u)showPic(x.img,u);continue}const b=await bytes(f);covers.set(k,URL.createObjectURL(new Blob([b])));if(x.img)showPic(x.img,covers.get(k));if(run!==coverRun)return}catch{if(run!==coverRun)return}}}
// Built-in covers are locked inside the app, so the box of the game is shown from the libretro thumbnail collection.
const ART='https://raw.githubusercontent.com/',boxes=new Map,shelves={};
const plainName=t=>t.normalize('NFKD').replace(/[\u0300-\u036f™®©℠]|TM(?=\W|$)/g,'').toLowerCase().replace(/\b(the|a|an|and)\b/g,'').replace(/[^\p{L}\p{N}]/gu,'').replace('starfy','stafy');
const shelf=n=>shelves[n]||=(async()=>{const r=await fetch(ART+'stefanstavrianos/retro-game-manager-switch/main/boxart/'+n+'.txt',{signal:AbortSignal.timeout(15000)});if(!r.ok)throw Error('no names');
  return(await r.text()).split('\n').filter(Boolean).map(l=>{const[file,serial='']=l.split('\t'),i=file.indexOf(' ('),t=i<0?file:file.slice(0,i);return{file,serial,name:plainName(t),head:plainName(t.split(' - ')[0]),tags:i<0?'':file.slice(i)}})})().catch(e=>{delete shelves[n];throw e});
async function boxOf(x,key){const serial=/^[A-Z]-([A-Z0-9]{4})_/.exec(x.code)?.[1],want=plainName(x.title),parts=x.title.split(/: | - /),head=plainName(parts[0]),swapped=parts.length>1?plainName(parts.reverse().join(' ')):'',near=({US:['USA','World','Europe'],EU:['Europe','World','USA'],JP:['Japan','World']})[regionOf(x.code)]||['World','USA','Europe','Japan'];
  const rank=b=>{const i=near.findIndex(r=>b.tags.includes(r));return(i<0?9:i)*100+(b.tags.match(/\(/g)||[]).length*5+(/Rev|Virtual|Collection|Classic/.test(b.tags)?3:0)},best=a=>a.sort((p,q)=>rank(p)-rank(q)||p.file.length-q.file.length)[0];
  const sets=[];for(const n of key==='gba'?['gba']:x.color?['gbc','gb']:['gb','gbc'])sets.push([n,await shelf(n)]);
  for(const test of[b=>serial&&b.serial===serial,b=>want&&b.name===want,b=>swapped&&b.name===swapped,b=>want.length>5&&b.head===want||head.length>5&&head!==want&&b.name===head,b=>want.length>11&&/^\d+ Games in/i.test(b.file)&&b.name.endsWith(want)])for(const[n,all]of sets){const b=best(all.filter(test));if(b)return ART+'libretro-thumbnails/Nintendo_-_'+({gb:'Game_Boy',gbc:'Game_Boy_Color',gba:'Game_Boy_Advance'})[n]+'/master/Named_Boxarts/'+encodeURIComponent(b.file)+'.png'}
  return''}
async function findBox(x,key){const k=key+x.code;if(!boxes.has(k))try{boxes.set(k,await boxOf(x,key))}catch{return''}return boxes.get(k)}
const showPic=(img,u)=>{img.onerror=()=>{img.hidden=true};img.src=u;img.hidden=false};
// the app's own files: they bring its built-in games and their covers
async function findDump(h){let level=[h];for(let i=0;i<5&&level.length;i++){const next=[];for(const d of level){const l=await opt(()=>d.getDirectoryHandle('titles'))&&await readList(d);if(l)return{list:l,romfs:d};if(next.length<40)for await(const x of d.values())if(x.kind==='directory')next.push(x)}level=next}
  const l=await learnFromApp(h);return l?{list:l,learned:l,romfs:h}:null}
async function useDump(d){if(d.learned)appList=d.learned;else{lib.list={...d.list,raw:null};lib.games=await gamesOf(lib.list,lib.romfs)}}   // no list on the card yet: start from the app's own
async function chooseDump(say){let h;try{h=await readFolder()}catch(e){if(e.name!=='AbortError')say(fail(e)[1],true);return null}
  say('Looking for the games of the app…');const d=await findDump(h);const ok=d&&Object.values(dig(d.list.json,d.list.at)).some(e=>(lib.key==='gba')===/\.gba$/i.test(romOf(e)));if(!ok){say('No '+APPS[lib.key].name+' games were found in this folder. Choose the RomFS of that app.',true);return null}dumps[lib.key]=d;return d}
$('restore').onclick=async()=>{if(busy)return;busy=true;try{const d=await chooseDump(note);if(!d)return;await findHidden();const n=lib.hidden.filter(x=>!x.mine).length;if(n){show='hidden';picked=null}showGames();loadCovers();
    note(n?plural(n,'built-in game')+(n===1?' is':' are')+' not in your list. Choose the ones to restore.':'All built-in games are in the list already. Their covers are shown now.')}
  catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false}};
$('fresh').onclick=()=>{if(busy)return;lib.fresh=true;showGames();$('add').disabled=false;note('New list ready. It is written to the card with your first game.')};
$('appfiles').onclick=async()=>{if(busy)return;busy=true;
  try{const d=await chooseDump(m=>{$('appmsg').textContent=m});if(d){await useDump(d);await findHidden();showGames();$('add').disabled=false;note('Found '+plural(Object.keys(dig(d.list.json,d.list.at)).length,'built-in game')+'. Nothing is written to the card until you save a change.');loadCovers()}}
  catch(e){$('appmsg').textContent=fail(e)[1]}finally{busy=false}};
$('toapps').onclick=()=>{if(!busy){coverRun++;scan()}};$('leave').onclick=async()=>{if(busy)return;await closeLink();card(2);to(2)};

// ---- descriptions: one text per game and language, outside the list ----------
const aboutKey=c=>'META_TITLE_COMMENT_'+c.replace(/-/g,'_');
async function loadTexts(){if(lib.texts)return;lib.texts=[];const d=lib.romfs&&await opt(()=>sub(lib.romfs,'bootapp/resources/strings'));if(!d)return;
  for await(const l of d.values()){if(l.kind!=='directory')continue;const f=await opt(()=>l.getFileHandle('strings.lng'));if(!f)continue;const raw=await bytes(f);try{const json=JSON.parse(new TextDecoder().decode(raw));if(json?.strings&&typeof json.strings==='object')lib.texts.push({lang:l.name,path:'bootapp/resources/strings/'+l.name+'/strings.lng',raw,json})}catch{}}}
const readAbout=c=>{const t=lib.texts.find(x=>/^en/i.test(x.lang)&&x.json.strings[aboutKey(c)])||lib.texts.find(x=>x.json.strings[aboutKey(c)]);return String(t?.json.strings[aboutKey(c)]||'').split(/\n\s*\n/).map(p=>p.replace(/\s*\n\s*/g,' ').trim()).filter(Boolean).join('\n\n')};
// the app does not break lines by itself
const wrapAbout=t=>t.trim().split(/\n/).map(p=>{const out=[''];for(const w of p.split(/\s+/)){const l=out.at(-1);if(l&&(l+' '+w).length>48)out.push(w);else out[out.length-1]=l?l+' '+w:w}return out.join('\n')}).join('\n');
function textFiles(p){if(p.back||p.del)return[];   // hidden games keep their texts
  const was=aboutKey(p.old),now=p.purge?null:aboutKey(p.stem),out=[];for(const t of lib.texts||[]){const s={...t.json.strings},kept=p.edit||p.drop?s[was]:undefined;if(p.purge)for(const x of p.many)delete s[aboutKey(x.old)];else if(now!==was&&p.drop)delete s[was];
    if(!p.purge){if(p.about!==p.aboutWas){if(p.about)s[now]=wrapAbout(p.about);else delete s[now]}else if(now!==was&&kept!==undefined)s[now]=kept}
    const x=JSON.stringify({...t.json,strings:s});if(x!==JSON.stringify(t.json))out.push([t.path,new TextEncoder().encode(x)])}return out}

// ---- one game: change or delete ------------------------------------------------
async function edit(x){if(busy)return;busy=true;coverRun++;note('Reading '+x.title+'…');const L=lib;
  try{original=null;found=[];hackName=x.title;ownCode=false;game={name:x.title,app:L.key,color:'#5a6ea8',info:{}};
    const f=x.mine?await openAt(L.romfs,x.rom):null;patched=f?await bytes(f):new Uint8Array(0);code=L.key==='gba'?text(patched,0xac,4):text(patched,0x13f,4);
    const own=dumps[L.key],m=f&&await study(x.e,L.romfs)||{from:x.e,rom:x.rom,old:x.code,pics:[]},inApp=!f&&own?await openAt(own.romfs,x.rom):null;
    if(!f)for(const v of new Set(strings(x.e).filter(v=>partsOf(v)&&/\.(png|jpe?g)$/i.test(v)))){const h=own&&await openAt(own.romfs,v),big=/cover|front|box/i.test(Object.keys(x.e).find(k=>x.e[k]===v)||'')||v===x.cover,box=!h&&big?await findBox(x,L.key):'',img=h?await pictureFile(h).catch(()=>null):box?await fetch(box,{signal:AbortSignal.timeout(8000)}).then(r=>r.blob()).then(createImageBitmap).catch(()=>null):null;m.pics.push({path:v,w:h&&img?.width||(big?512:400),h:h&&img?.height||(big?512:300),now:img})}
    plan={...L.list,before:L.list.raw,contents:L.contents,dir:L.dir,romfs:L.romfs,made:[],moved:[],...m,edit:true,key:x.key,item:x,builtin:!f,title:x.title,clock:!!f&&hasMagic(patched)};
    await loadTexts();shots=[];stopEmu();if(f)takeShots(patched);else if(inApp)takeShots(await bytes(inApp));await details();note('')}
  catch(e){const[m,n]=fail(e);note(m+'. '+n,true)}finally{busy=false}}
// ---- link play ------------------------------------------------------------------
// compatible_titles holds the codes of the games that can connect. In the built-in games the game itself comes first and SinglePak last.
const LINK='compatible_titles',SINGLE='SinglePak',linked=()=>{const v=plan.entry[LINK];return Array.isArray(v)?v.filter(x=>typeof x==='string'):[]};
function setLinks(codes){const e=plan.entry,all=new Set(codes),list=[...all.has(plan.stem)?[plan.stem]:[],...[...all].filter(c=>c!==plan.stem&&c!==SINGLE),...all.has(SINGLE)?[SINGLE]:[]],put=[LINK,list],out=Object.entries(e).filter(([k])=>k!==LINK);
  if(list.length){const was=Object.keys(e).indexOf(LINK),at=was>=0?was:out.findIndex(([k])=>k==='code')+1;out.splice(at,0,put)}plan.entry=Object.fromEntries(out)}
function showLinks(){const p=plan,on=new Set(linked()),use=p.edit||p.drop||p.code?LINK in p.entry||lib.games.some(x=>LINK in x.e):false;$('linkbox').hidden=!use;if(!use)return;
  const self=new Set([p.stem,p.old]),games=lib.games.filter(x=>!self.has(x.code)),names=new Map(games.map(x=>[x.code,x.title]));
  p.linkFirst??=new Set(on);p.linkMore??=new Set;for(const c of on)if(c!==p.stem&&c!==SINGLE&&!names.has(c))p.linkMore.add(c);p.linkMore.delete(p.stem);
  const rows=[[p.stem,'Another copy of this game'],...[...p.linkMore].map(c=>[c,'Not in your list']),...games.filter(x=>p.linkFirst.has(x.code)).map(x=>[x.code,x.title]),...games.filter(x=>!p.linkFirst.has(x.code)).map(x=>[x.code,x.title]),[SINGLE,'Single-Pak: the others need no copy of the game']];
  const box=$('links'),top=box.scrollTop,focus=document.activeElement?.dataset?.link;
  box.replaceChildren(...rows.map(([c,t])=>{const i=make('input',{type:'checkbox',checked:on.has(c),autocomplete:'off'});i.dataset.link=c;i.onchange=()=>{const now=linked();setLinks(i.checked?[...now,c]:now.filter(x=>x!==c));showRaw()};return make('label',{},i,make('span',{},t,make('small',{textContent:c})))}));
  box.scrollTop=top;if(focus)[...box.querySelectorAll('input')].find(i=>i.dataset.link===focus)?.focus({preventScroll:true});
  const list=linked(),lost=list.filter(c=>c!==p.stem&&c!==SINGLE&&!names.has(c)),hints=[];
  if(!list.length)hints.push('Nothing is ticked, so this game has no link play.');
  else{if(list[0]!==p.stem)hints.push('The built-in games name themselves first. Tick or untick anything here and the order is put right.');
    if(lost.length)hints.push('Not in your list: '+lost.join(', ')+'.');
    if(on.has(SINGLE)&&!p.entry.onecartridge_guides)hints.push('The built-in games use Single-Pak only together with pictures of instructions, which this game does not have.')}
  $('linkmsg').textContent=hints.join(' ')}
$('linkadd').onclick=()=>{const c=$('linkcode').value.trim();if(!/^[A-Z]-[A-Z0-9]{4}_[a-z]$/.test(c)){$('linkmsg').textContent='A code looks like A-BPRE_e.';return}$('linkcode').value='';setLinks([...linked(),c]);showRaw();$('links').scrollTop=0};
$('linkcode').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('linkadd').click()}};
// a new game must not take over the partners of the game that served as its pattern
function ownLinks(){const p=plan;if(p.edit||p.drop||!(LINK in p.entry))return;setLinks(+p.entry.players_count>1?[p.stem]:[]);p.linkFirst=p.linkMore=undefined;p.first=JSON.stringify(p.entry);showFields()}

function afterDetails(){const p=plan;ownLinks();p.about=p.aboutWas=p.edit||p.drop?readAbout(p.old):'';
  $('about').value=p.about;$('aboutbox').hidden=!lib.texts?.length;$('artbox').hidden=!p.slots.length;$('romfacts').hidden=!patched.length;
  $('lead').textContent=p.builtin?'This game is built into the app. Your changes go on the card, over the app’s own.':p.edit?'Change anything you like, then save.':'Filled in from your ROM. Change anything you like.'+(p.noDate?' The release date is not in the ROM, so check it.':'');
  $('clockline').hidden=!p.clock&&!p.clash;$('clockline').textContent=p.clock?'Its clock follows the Switch.'+(p.once?' Set the time once inside the game.':''):p.clash?'Another mod uses the place of the clock plugin, so the game is added without the clock patch.':'';
  $('del').hidden=!p.edit;$('same').textContent='';$('back2').onclick=()=>{if(!busy){stopEmu();p.edit?backToGames():to(1)}}}
$('about').oninput=e=>{plan.about=e.target.value.trim()};
const backToGames=()=>{to(7);showGames();loadCovers()};
const changed=p=>p.code||p.drop||p.romPath!==p.rom||JSON.stringify(p.entry)!==JSON.stringify(p.from)||p.slots.some(s=>s.pick!=='keep'||s.fill)||p.about!==p.aboutWas;
$('next').onclick=()=>{if(busy)return;if(!changed(plan)){$('same').textContent='You have not changed anything yet.';return}prepare();to(4)};
$('del').onclick=()=>{if(busy)return;const keep=plan;deleteGames([keep.item]);plan.keep=keep;prepare();to(4)};

// ---- step 1: a ROM from this computer ---------------------------------------------
const cleanName=f=>{let n=f.replace(/\.[^.]*$/,'').replace(/_/g,' ').replace(/\s*[([][^)\]]*[)\]]/g,'').trim();const m=/^(.*?), (The|A|An)( - .*)?$/.exec(n);if(m)n=m[2]+' '+m[1]+(m[3]||'');return n.replace(/ - /g,': ').slice(0,80)||'New game'};
function templateOf(key){const c='X-XXXX_e',f='/titles/'+c+'/'+c,none='None',e={code:c,copyright:'',cover:f+'.png',details_screen:f+'-details.png',lcla6_release_date:'2001-01-01',players_count:1,publisher:'Maker',release_date:'2001-01-01',rewind_interval:1.5,rom:f+(key==='gba'?'.gba':'.gbc'),save_count:1,simultaneous:false,sort_publisher:'maker',sort_title:'x',title:'X',title_ko:'X',volume:1,...key==='gba'?{fadein:[3,0],title_zhHans:'ー',title_zhHant:'ー'}:{'DMG_MGB-Default':none,'DMG_MGB-Nostalgic':none,'CGB-Default':none,'CGB-Nostalgic':none,platform:'CGB'}};
  const old=key==='gba'?'A-XXXX_e':'C-XXXX_e';return{from:mapText(e,v=>v.split(c).join(old)),old,rom:e.rom.split(c).join(old),pics:[{path:e.cover.split(c).join(old),w:512,h:512},{path:e.details_screen.split(c).join(old),w:400,h:300}]}}
async function planNew(){const L=lib;let p=L.fresh&&!L.list?null:await planAdd(L.contents,L.dir,L.romfs);if(p)return p;
  const standard=!L.list||L.list.file.join('/')==='titles/lclassics.titlesdb'&&Object.values(dig(L.list.json,L.list.at)).every(e=>e.code&&e.rom&&e.cover);if(!standard)return{stop:'The list of this app has a shape that this page does not know. Use the app’s own files.'};
  p={json:{titles:{}},at:['titles'],file:['titles','lclassics.titlesdb'],before:null,...L.list,...templateOf(L.key),contents:L.contents,dir:L.dir,romfs:L.romfs,made:[],moved:[]};if(L.list)p.before=L.list.raw;
  p.code=await freeCode(p,L.romfs);return p.code?p:{stop:'Every code for this game is already used.'}}
// a question under the file: true, false, or null if the user goes back
let answer=null;
function ask(title,text,yes='Add it as it is',no=''){$('ask').querySelector('b').textContent=title;$('ask').querySelector('p').textContent=text;$('askyes').textContent=yes;$('askno').textContent=no;$('askno').hidden=!no;$('ask').hidden=false;$('drop').inert=true;$('askyes').focus();
  return new Promise(ok=>{answer=v=>{answer=null;$('ask').hidden=true;$('drop').inert=false;ok(v)}})}
$('askyes').onclick=()=>answer?.(true);$('askno').onclick=()=>answer?.(false);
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
    const h=sha1(d),g=GAMES.find(g=>(g.app==='gba')===gba&&id.startsWith(g.match)),good=ORIGINALS.has(h),ready=hasMagic(d),base=Object.keys(TESTED).find(k=>TESTED[k]===h)||h;let o=null,once=false;
    const known=g&&(ORIGINALS.has(base)||good),maker=gba?text(d,0xb0,2):d[0x14b]===0x33?text(d,0x144,2):d[0x14b]===1?'01':'';
    hackName=known?'Pokémon '+g.name+' Version':HACKS[base]||cleanName(file.name);ownCode=!!known||/^[A-Z0-9]{4}$/.test(code)&&!/^(BPR|BPG|BPE|AXV|AXP|BYT|AAU|AAX)/.test(code);
    game={name:known?g.name:hackName,app:L.key,color:g?.color||'#5a6ea8',info:known?g.info:{date:'2001-01-01',players:1,copyright:'',publisher:maker==='01'||g?'Nintendo':'',saves:1}};if(g)$('drop').style.setProperty('--cart',g.color);
    let clash=false;
    if(!ready){card(1,0,hackName+' found','Looking for a clock in the game…');await pause(30);const c=findClock(d,gba);if(c.d&&TESTED[h]&&TESTED[h]!==sha1(c.d))delete c.d;clash=!!c.d&&L.plugin==='other';
      if(c.kind){card(1);const yes=await ask(...clash?['This game has a clock','It could follow the clock of the Switch, but another mod uses the place of the clock plugin. The game can be added without this.']:c.d?['This game has a clock','Do you want it to follow the clock of your Switch? The app does not keep the time of a cartridge by itself.'+(c.set?' This page has not met this clock before, so make a copy of your save first. Then set the time once inside the game.':''),'Yes, use the clock of the Switch','No, leave it as it is']
        :c.kind==='own'?['This game seems to keep its own time','It counts time inside the game and does not ask a clock chip, so it cannot follow the clock of the Switch. The game can be added as it is.']:['This game has a clock','It is a kind that this page cannot connect to the clock of the Switch. The game can be added, but its clock may stand still.']);
        if(yes===null)return card(1);if(yes&&c.d&&!clash){o=c.d;once=!!c.set}}}
    const clock=ready||!!o;patched=clock&&o?o:d;fromHash=h;toHash=sha1(patched);
    const twin=L.games.find(x=>x.title.toLowerCase()===hackName.toLowerCase());
    card(1,0,hackName+(clock?' found. Its clock will follow the Switch':' found'),twin?'A game with this name is already in the app. This one is added next to it.':'');
    shots=[];takeShots(patched);const p=await planNew();if(p.stop)return no('The game cannot be added',p.stop);p.from={...p.from,[joined(p.from)]:newest(L.list)};
    plan=Object.assign(p,{edit:false,clock,once,clash,noDate:!known,title:hackName});await loadTexts();await pause(700);await details()}
  catch(e){no('The game could not be read',e.message||'Try choosing it again.')}finally{busy=false}}
$('file').onchange=e=>{const f=e.target.files[0];check(f);e.target.value=''};
$('add').onclick=()=>{if(busy||!lib)return;coverRun++;card(1);$('drop').style.removeProperty('--cart');to(1)};
$('back1').onclick=()=>{if(answer){answer(null);busy=false}if(!busy){stopEmu();backToGames()}};
for(const t of['dragenter','dragover'])addEventListener(t,e=>{e.preventDefault();if(step===1)$('drop').classList.add('over')});
addEventListener('dragleave',e=>{if(!e.relatedTarget)$('drop').classList.remove('over')});
addEventListener('drop',e=>{e.preventDefault();$('drop').classList.remove('over');check(e.dataTransfer.files[0])});
