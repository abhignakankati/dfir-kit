import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
WATCH = {4625: "Failed logon", 4688: "Process created",
         4720: "User account created", 7045: "New service installed",
         1102: "Audit log cleared"}
def parse_evtx(path):
    events = []
    with Evtx(path) as log:
        for rec in log.records():
            root = ET.fromstring(rec.xml())
            eid = int(root.find("e:System/e:EventID", NS).text)
            if eid in WATCH:
                t = root.find("e:System/e:TimeCreated", NS).get("SystemTime")
                events.append({"event_id": eid, "time": t, "meaning": WATCH[eid]})
    return events