"""Checks that a started app answers with its page and opens an SD card. Used by the GitHub workflow."""
import json, os, re, tempfile, time, urllib.error, urllib.request

url = "http://127.0.0.1:8723"
for _ in range(60):
    try: page = urllib.request.urlopen(url, timeout=5).read().decode(); break
    except OSError: time.sleep(1)
else: raise SystemExit("The app did not start.")
token = re.search(r'managerBridge="([^"]+)"', page).group(1)
assert "Retro Game Manager" in page


def api(what, body=None):
    return urllib.request.urlopen(urllib.request.Request(f"{url}/api/{what}", body, {"X-Manager": token}), timeout=20).read()


card = tempfile.mkdtemp(); app = "/atmosphere/contents/010012F017576000"
os.makedirs(card + app)
api("connect", json.dumps(dict(kind="card", path=card)).encode())
api("mkdir?path=" + app + "/exefs", b"")
api("write?path=" + app + "/exefs/test", b"clock"); api("write?path=" + app + "/exefs/test", b"clock 2")
assert open(card + app + "/exefs/test", "rb").read() == b"clock 2"
assert api("read?path=" + app + "/exefs/test&at=0&n=7") == b"clock 2"
assert [e["name"] for e in json.loads(api("list?path=" + app + "/exefs"))] == ["test"]
api("remove?path=" + app + "/exefs/test", b"")
try: api("write?path=/boot.dat", b"x"); raise SystemExit("It wrote outside the app folders.")
except urllib.error.HTTPError as e: assert e.code == 502
print("The app works.")
