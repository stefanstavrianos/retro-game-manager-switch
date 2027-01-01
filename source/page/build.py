#!/usr/bin/env python3
"""build.py - makes ../../index.html from the files in this folder.
engine.html is the page of SwitchRTC (github.com/stefanstavrianos/SwitchRTC), copied as it is. It brings the
connections, the clock patch, the list format, the pictures and the details. To update the engine, copy the new file."""
import os, re
here = os.path.dirname(os.path.abspath(__file__)); top = os.path.join(here, "..", "..")
read = lambda *p: open(os.path.join(*p), encoding="utf-8").read()
s = read(here, "engine.html"); parts = dict(re.findall(r"<!--(\w+)-->\n(.*?)(?=<!--\w+-->|\Z)", read(here, "parts.html"), re.S))


def swap(a, b):
    global s
    assert s.count(a) == 1, (s.count(a), a[:90]); s = s.replace(a, b)


def cut(a, b, new):
    """Replaces everything from a up to b."""
    global s
    assert s.count(a) == 1, (s.count(a), a[:90]); i = s.index(a); j = s.index(b, i); s = s[:i] + new + s[j:]


swap("<title>SwitchRTC</title>", parts["HEAD"].strip())
cut('<meta name="claude:search"', "\n", '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>')
swap("<h1>SwitchRTC <small>Beta</small></h1>", "<h1>Retro Game Manager <small>Beta</small></h1>")
cut('<ol id="rail">', '</header>', '<ol id="rail"><li>Connect</li><li>App</li><li>Games</li></ol>')
# small changes in the shared code
swap("{...game.info,publisher:'Nintendo',saves:0}", "{publisher:'Nintendo',saves:0,...game.info}")
swap("e[k]=Math.max(...all.map(x=>+x[k]||0))+1", "e[k]=Math.max(0,...all.map(x=>+x[k]||0))+1")
# the loudness of a game, not a number of its own
swap("else if(Number.isInteger(o)&&(k==='volume'||", "else if(k==='volume')e[k]=100;\n    else if(Number.isInteger(o)&&(")
# step 1: any Game Boy game
cut('<div><h2 tabindex="-1">Choose your Pokémon ROM</h2>', '<div class="card" id="c1"', '<div><h2 tabindex="-1">Choose a game</h2><p>A .gba, .gbc or .gb file from this computer. Your file is not changed. If the game has a clock, you can let it follow the clock of the Switch.</p>\n')
swap('<button autocomplete="off" id="anyway" hidden>Use this ROM anyway</button></div>', '<div class="card" id="ask" role="group" hidden><b></b><p></p><div class="row"><button autocomplete="off" id="askyes"></button><button autocomplete="off" class="plain" id="askno"></button></div></div><button autocomplete="off" class="plain" id="back1">Back to the games</button></div>')
setup = '<div id="setup" hidden><b></b><p></p><div class="getapp" id="appnow"></div><details id="applater" hidden><summary>If it does not work, use the app</summary><div class="getapp"></div></details></div>\n'
# step 2: connect comes first
swap("<p>Save inside the game and close the app first.</p>\n", "<p>See, add, change and delete the games in your Nintendo Classics apps. Close the app on the Switch first.</p>\n" + setup)
cut('<div class="row"><button autocomplete="off" id="tozip"', "</div></div></div>\n<div id=\"p-usb\"", "")
cut('<details id="appbox">', "</div>\n<svg", "")
# step 3: details
swap("<p>Filled in from your ROM. Change anything you like.</p>\n<div id=\"fields\"></div>", '<p id="lead"></p><p id="clockline"></p>\n<div id="fields"></div>\n<label id="aboutbox">Description<textarea id="about" autocomplete="off"></textarea></label>\n<fieldset id="linkbox" hidden><legend>Link play</legend><p>Tick the games that this one can connect to. Only this game changes, so set the other one too.</p><div id="links"></div><div class="row"><input id="linkcode" autocomplete="off" spellcheck="false" maxlength="20" placeholder="A-BPRE_e" aria-label="Code of another game"><button autocomplete="off" class="plain" type="button" id="linkadd">Add a code</button></div><p id="linkmsg" role="status"></p></fieldset>')
swap("<details><summary>Read from the ROM</summary>", '<details id="romfacts"><summary>Read from the ROM</summary>')
swap('<div class="row"><button autocomplete="off" id="next">Continue</button><button autocomplete="off" class="plain" data-to="2">Back</button></div>', '<div class="row"><button autocomplete="off" id="next">Continue</button><button autocomplete="off" class="plain" id="back2">Back</button><button autocomplete="off" id="del">Delete game</button><p id="same" role="status"></p></div>')
cut('<section class="step win" id="s5" hidden>', "</main>", parts["DONE"] + parts["LIBRARY"] + parts["CSS"] + parts["MORE"])
# the first thing on the page is the connection, also before the code runs
swap('<section class="step win" id="s1">', '<section class="step win" id="s1" hidden>')
swap('<section class="step win" id="s2" hidden>', '<section class="step win" id="s2">')
# code
cut("function to(n){", "all('[data-to]')", """function to(n){step=n;for(let i=1;i<8;i++)$('s'+i).hidden=i!==n;$('more').hidden=n!==2||!!window.managerBridge;const at=n===2?0:n===6?1:2;
  [...$('rail').children].forEach((l,i)=>{l.className=i<at?'done':i===at?'now':'';i===at?l.setAttribute('aria-current','step'):l.removeAttribute('aria-current')});
  scrollTo(0,0);$('s'+n).querySelector('h2').focus({preventScroll:true})}
""")
cut("async function check(file){", "// ---- the Switch itself instead", "")
swap("  parent(d){return typeof d.id", """  async installed(){const out=[];for(const id of this.u32s((await this.call(0x1004)).data)){const d=(await this.call(0x1005,[id])).data,label=this.text(d,26)[0];if(!/installed/i.test(label))continue;
      for(const h of this.u32s((await this.call(0x1007,[id,0,0xffffffff])).data).slice(0,600))out.push(this.text((await this.call(0x1008,[h])).data,52)[0])}return out}
  parent(d){return typeof d.id""")
swap(";$('appbox').hidden=!canPick&&!window.switchrtcBridge&&!(navigator.usb&&!window.claude&&self===top);", ";")
s = s.replace("You can install from this page", "You can manage your games from this page")
cut("async function scan(){", "$('pick').onclick", "")
cut("$('appfiles').onclick=", "// ---- the three ways to connect", "")
swap("$('tozip').onclick=()=>{zipMode=true;prepare();to(4)};\n", "")
swap("(hackName?tries:[code,...tries])", "(hackName&&!ownCode?tries:[code,...tries])")
swap("const facts=()=>{const d=patched,", "const facts=()=>{const d=patched;if(!d.length)return[];const ")
swap("p.canColor=game.app==='gb'&&", "p.canColor=!p.builtin&&game.app==='gb'&&")
swap("  if(now){const l=", "  if(now&&!plan.builtin){const l=")
swap("showFields();showArt();to(3)}\n$('next').onclick=()=>{if(busy)return;prepare();to(4)};", "showFields();showArt();afterDetails();to(3)}")
cut("// ---- step 4: install ---", "// ---- the village behind the page", read(here, "clock.js") + "\n" + read(here, "library.js") + "\n" + read(here, "save.js") + "\n")
swap("tick();setInterval(tick,1000);to(1);", "tick();setInterval(tick,1000);to(2);")
swap("const style=(o,v)=>low(o)?", "const style=(o,v)=>low(o)&&/[a-z]/.test(o)?")
swap("f=p.edit&&await openAt(p.romfs,path)", "f=p.edit&&p.romfs&&await openAt(p.romfs,path)")
swap("pick:moved||(f?'keep':'auto'),now:f?await pictureFile(f):null", "pick:moved||(f||p.builtin?'keep':'auto'),now:f?await pictureFile(f):x.now||null")
swap(":'No pictures could be taken from this ROM.", ":plan.builtin?'This picture is inside the app. Choose one of your own to replace it.':'No pictures could be taken from this ROM.")
swap("[['Now on the card','keep'", "[[P.builtin?'Now in the app':'Now on the card','keep'")
# link play: the list of partners holds codes, not files, so it can be changed
swap("some(x=>partsOf(x)||x.includes(plan.stem))", "some(x=>partsOf(x)||!Array.isArray(v)&&x.includes(plan.stem))")
swap("function showRaw(){const e=plan.entry;", "function showRaw(){showLinks();const e=plan.entry;")
# pictures of another game, such as borrowed instructions, may be inside the app
swap("if(/^\\/.*\\.\\w{2,8}$/.test(v)&&partsOf(v))return null;continue}", "if(/^\\/.*\\.\\w{2,8}$/.test(v)&&partsOf(v)&&v.includes(stemOf(romOf(e)||v)))return null;continue}")
# names
for a, b in (("switchrtc.py", "retro-game-manager.py"), ("stefanstavrianos/SwitchRTC/releases", "stefanstavrianos/retro-game-manager-switch/releases"), ("stefanstavrianos.github.io/SwitchRTC/", "stefanstavrianos.github.io/retro-game-manager-switch/"),
             ("SwitchRTC.exe", "RetroGameManager.exe"), ("SwitchRTC.deb", "RetroGameManager.deb"), ("SwitchRTC.rpm", "RetroGameManager.rpm"), ("window.switchrtcBridge", "window.managerBridge"), ("window.switchrtcUsb", "window.managerUsb"),
             ("X-SwitchRTC", "X-Manager"), ("switchrtc-ftp", "manager-ftp"), ("switchrtc-backup", "retro-game-manager-backup"), ("The SwitchRTC app", "The app"), ("not affiliated with Nintendo, Game Freak or The Pokémon Company", "not affiliated with Nintendo")):
    assert a in s, a; s = s.replace(a, b)
left = sorted(set(re.findall(r".{0,40}switchrtc.{0,30}", s, re.I)))
assert not left, left
swap("%CLOCKLINK%", '<a href="https://stefanstavrianos.github.io/SwitchRTC/">SwitchRTC, the clock patcher</a>')
open(os.path.join(top, "index.html"), "w", encoding="utf-8").write(s)
