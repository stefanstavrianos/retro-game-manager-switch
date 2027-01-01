// ---- saving --------------------------------------------------------------------
let jobs=[];
const draw=()=>{$('jobs').replaceChildren(...jobs.map(j=>{const l=document.createElement('li'),d=document.createElement('div'),b=document.createElement('b'),c=document.createElement('code');l.className=j.s||'';b.textContent=j.t;c.textContent=j.p;d.append(b,c);l.append(document.createElement('i'),d);return l}))};
const pluginBytes=()=>bin(APPS[game.app].plugin);
function prepare(){const p=plan,base='atmosphere/contents/'+APPS[game.app].id+'/',name=p.del?p.title:titleOf(p.entry,p.stem);card(4);p.name=name;
  $('h3').textContent=(p.del?p.builtin?'Hide ':'Delete ':p.edit||p.drop?'Save ':'Add ')+name+(p.del?'?':'');$('go').textContent=p.del?p.builtin?'Hide it':'Delete it':p.edit||p.drop?'Save':'Add game';$('go').disabled=false;$('back3').hidden=false;$('back3').onclick=()=>{if(!busy){p.del=false;to(3)}};
  $('p3').textContent=(p.del?p.builtin?'It leaves the list of the app. The game itself stays inside the app.':'Its ROM and pictures are deleted from the card. Saves are not touched.':'Your saves and other games are not touched.')+(p.before?' A copy of the old list stays on the card, and you can undo this on the next page.':' You can undo this on the next page.');
  const files=!p.del,gone=p.del?!p.builtin:!!p.drop||p.edit&&p.romPath!==p.rom;
  jobs=[...p.before?[{t:'Copy of the current list',p:base+'switchrtc-backup/',k:'copy'}]:[],...files?[{t:p.code&&!p.drop?'Game and pictures':'Game files',p:base+'romfs'+(p.rom[0]==='/'?'':'/')+p.romPath.split('/').slice(0,-1).join('/')+'/',k:'files'}]:[],...!p.del&&p.clock&&!hadPlugin?[{t:'Clock plugin',p:base+'exefs/subsdk9',k:'plugin'}]:[],
    {t:'List of games',p:base+'romfs/'+p.file.join('/'),k:'list'},...gone?[{t:'Remove old files',p:base+'romfs'+(p.rom[0]==='/'?'':'/')+p.rom.split('/').slice(0,-1).join('/')+'/',k:'gone'}]:[],{t:'Check everything',p:'Reads the files back from the card',k:'check'}];draw()}
$('go').onclick=async()=>{
  if(busy)return;busy=true;$('go').disabled=true;$('back3').hidden=true;card(4);let cur;const p=plan,slash=x=>x.replace(/^\//,'');
  const run=async(k,f)=>{const j=jobs.find(j=>j.k===k);if(!j)return;cur=j;j.s='run';draw();await pause(40);await f();j.s='ok';draw()};
  try{p.undo=[];let out={files:[],list:null},texts=[],dir=p.dir,rf=p.romfs,nothing=false;const at=p.file.join('/');
    const old=p.del?p.builtin?[]:[p.rom,...p.pics.map(x=>x.path)]:[...p.drop?.paths||[],...p.edit&&p.romPath!==p.rom?[p.rom]:[]];
    await run('copy',async()=>{const now=await reach(p.romfs,at);if(!now||sha1(await bytes(now))!==sha1(p.before))throw Error('The list changed in the meantime. Go back to the games and try again.');
      const d=new Date,stamp=[d.getFullYear(),d.getMonth()+1,d.getDate(),d.getHours(),d.getMinutes(),d.getSeconds()].map(x=>String(x).padStart(2,'0')).join('');await put(await p.dir.getDirectoryHandle('switchrtc-backup',{create:true}),stamp+'-'+p.file.at(-1),p.before)});
    if(p.del){const json=structuredClone(p.json),list=dig(json,p.at);if(Array.isArray(list))list.splice(p.key,1);else delete list[p.key];nothing=!Object.keys(list).length;out.list=new TextEncoder().encode(JSON.stringify(json))}
    p.touched=true;
    await run('files',async()=>{out=await build(p);dir=await p.contents.getDirectoryHandle(APPS[game.app].id,{create:true});rf=await dir.getDirectoryHandle('romfs',{create:true});for(const[path,x]of out.files)await swap(rf,path,x,p.undo)});
    await run('plugin',async()=>{if(lib.plugin==='other')throw Error('Another mod uses the place of the clock plugin.');const x=await dir.getDirectoryHandle('exefs',{create:true});p.undo.push(()=>dropAt(dir,'exefs/subsdk9'));await put(x,'subsdk9',pluginBytes())});
    await run('list',async()=>{texts=textFiles(p);for(const[path,x]of texts)await swap(rf,path,x,p.undo);if(!out.list)return;
      p.undo.unshift(async()=>{if(!p.before)return dropAt(rf,at);await putAt(rf,at,p.before);if(sha1(await bytes(await reach(rf,at)))!==sha1(p.before))throw Error('The old list could not be restored.')});
      if(nothing)await dropAt(rf,at);else await putAt(rf,at,out.list)});   // without a list of its own, the app shows its built-in games again
    await run('gone',async()=>{for(const path of old.filter(g=>!out.files.some(([w])=>slash(w)===slash(g)))){const f=await reach(rf,path);if(!f)continue;const was=await bytes(f);p.undo.push(()=>putAt(rf,path,was));await dropAt(rf,path)}});
    await run('check',async()=>{for(const[path,x]of[...out.files,...texts,...out.list&&!nothing?[[at,out.list]]:[]]){const f=await reach(rf,path);if(!f||sha1(await bytes(f))!==sha1(x))throw Error(path+' on the card does not match. The card may be faulty.')}
      for(const path of old)if(!out.files.some(([w])=>slash(w)===slash(path))&&await reach(rf,path))throw Error(path+' could not be removed.')});
    covers.delete(lib.key+p.old);covers.delete(lib.key+p.stem);stopEmu();
    $('h5').textContent=p.name+(p.del?p.builtin?' is hidden':' is deleted':p.edit||p.drop?' is saved':' is added');$('t1').textContent=nothing?'That was the last game in the list, so the app shows its built-in games again.':'To see it on the Switch, close the app with X and open it again.';$('t2').textContent=lastStep();$('undo').hidden=false;await pause(500);card(5);to(5);world.cheer()}
  catch(e){if(cur)cur.s='err';draw();let back='';if(p.touched){try{await rollback();back=' The card was put back as it was.'}catch{back=' The old list is in the switchrtc-backup folder.'}}const[m,n]=fail(e);card(4,1,m,n+back);$('go').disabled=false;$('go').textContent='Try again';$('back3').hidden=false}
  finally{busy=false}};
async function rollback(){const p=plan;for(const f of p.undo)await f();p.undo=[];p.touched=false}
$('undo').onclick=async()=>{if(busy)return;busy=true;$('undo').disabled=true;card(5,0,'Restoring…','');
  try{await rollback();card(5,0,'Everything is back as it was','');$('undo').hidden=true}catch(e){card(5,1,...fail(e))}finally{busy=false;$('undo').disabled=false}};
$('restart').onclick=()=>{if(!busy){card(5);openApp(lib.key)}};
