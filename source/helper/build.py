#!/usr/bin/env python3
"""build.py - makes ../../index.html, puts it into helper.py and writes ../../retro-game-manager.py"""
import base64, os, runpy, textwrap, zlib
here = os.path.dirname(os.path.abspath(__file__)); top = os.path.join(here, "..", "..")
runpy.run_path(os.path.join(here, "..", "page", "build.py"))
html = open(os.path.join(top, "index.html"), encoding="utf-8").read()
# the app serves one file only: no search or sharing tags, and the icon goes inside
icon = base64.b64encode(open(os.path.join(top, "icon.svg"), "rb").read()).decode()
first, last = html.index('<meta name="description"'), html.index("</script>", html.index("application/ld+json")) + 9
html = html[:first] + '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,' + icon + '">' + html[last:]
page = base64.b64encode(zlib.compress(html.encode(), 9)).decode()
with open(os.path.join(top, "retro-game-manager.py"), "w", encoding="utf-8") as f:
    f.write(open(os.path.join(here, "helper.py"), encoding="utf-8").read() + "\n".join(textwrap.wrap(page, 100)) +
            '\n"""\n\nif __name__ == "__main__":\n    main()\n')
