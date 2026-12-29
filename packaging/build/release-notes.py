"""release-notes.py VERSION: what is new in this version, from
docs/site.json, as the <description> of an AppStream release (on standard
output; nothing if nothing is new). Items built since the last release
("next") are in this build too. Left out: what concerns only building
Gallium, or only macOS or Windows."""
import json
import sys
from xml.sax.saxutils import escape

version = sys.argv[1]
with open("docs/site.json", encoding="utf-8") as f:
    site = json.load(f)


def new(section):
    return [i for i in site[section] if i.get("since") in (version, "next")]


lines = [f"{i['title']}: {i['text']}" for i in new("features") if i["area"] != "Builds"]
lines += [f"New device: {i['name']}" for i in new("hardware")]
lines += [i["text"] for i in new("fixes")]
lines = [t.replace("`", "") for t in lines if not t.startswith(("On macOS", "On Windows"))]
if lines:
    items = "".join(f"<li>{escape(t)}</li>" for t in lines)
    print(f"<description><p>What is new:</p><ul>{items}</ul></description>")
