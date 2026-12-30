#!/usr/bin/env python
# -----------------------------------------------------------------------------
#
# Copyright 2013-2019 lispers.net - Dino Farinacci <farinacci@gmail.com>
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# -----------------------------------------------------------------------------
#
# lisp-sc.py
#
# Usage: python -O lisp-sc.py [<user:pw@host:port>] [<eid>] | [<site>]
#        python -O lisp-sc.py [<host:port>] [<eid>]
#        python -O lisp-sc.py [<host>] [<eid>]
#
# Dispay the LISP registered mappings in the map-server a command that
# displays the table as it looks like on the web interface.
#
#------------------------------------------------------------------------------
from __future__ import print_function
from future import standard_library
standard_library.install_aliases()
from subprocess import getoutput
import sys
import json

#------------------------------------------------------------------------------

def green(string):
    return("\033[92m" + string + "\033[0m")
#enddef

def dark_green(string):
    return("\033[32;1m" + string + "\033[0m")
#enddef

def red(string):
    return("\033[91m" + string + "\033[0m")
#enddef

def blue(string):
    return("\033[94m" + string + "\033[0m")
#enddef

def orange(string):
    # 256-color orange (xterm 208); geo-location is a warm cousin of the red
    # RLOC it sits under. Swap 208 -> 214 (gold) or 166 (burnt) to taste.
    return("\033[38;5;208m" + string + "\033[0m")
#enddef

def unblue(string):
    s = string.replace("\033[94m", "")
    s = s.replace("\033[0m", "")
    return(s)
#enddef

def bold(string):
    return("\033[1m" + string + "\033[0m")
#enddef

def unbold(string):
    s = string.replace("\033[1m", "")
    s = s.replace("\033[0m", "")
    return(s)
#enddef

def uncolor(string):
    s = unblue(string)
    s = unbold(s)
    return(s)
#enddef

def timed_out(ts):
    if (ts.find("days") != -1): return(bold(red(ts)))
    h, m, s = ts.split(":")
    if (int(h) != 0): return(bold(red(ts)))
    if (int(m) >= 3): return(bold(red(ts)))
    return(ts)
#enddef

def color_rles(rles):
    rles = uncolor(rles)
    rles = rles.split(",")
    rle = ""
    for entry in rles:
        i = entry.find("(")
        rle += red(entry[0:i])
        j = entry.find(")")
        rn = blue(entry[i+1:j])
        rle += "({}),".format(rn)
    #endfor
    rle = rle[0:-1]
    return(rle)
#enddef

#
# Reverse-geocode a lisp_geo.print_geo() string to a human place name, like the
# iOS lig does with CLGeocoder. This is done HERE in the client (lisp-sc), not
# in the API provider. Uses geopy's Nominatim (OpenStreetMap); no API key and
# no personal data is sent (a generic User-Agent is used). Results are cached
# per coord string, lookups are throttled to Nominatim's 1 req/sec policy, and
# everything degrades gracefully (returns None) if geopy or the network is not
# available.
#
geo_cache = {}
geo_coder = None
geo_coder_tried = False
geo_disabled = False
geo_last_lookup = 0

def geo_to_decimal(coords):
    #
    # Parse "<deg>-<min>-<sec>-<N|S>-<deg>-<min>-<sec>-<E|W>[-<alt>][/<radius>]"
    # into signed decimal degrees (N=+lat, S=-lat, E=+lon, W=-lon).
    #
    body = coords.split("/")[0]
    p = body.split("-")
    if (len(p) < 8): return(None)
    try:
        lat = int(p[0]) + (int(p[1]) * 60 + int(p[2])) / 3600.0
        if (p[3].upper() == "S"): lat = -lat
        lon = int(p[4]) + (int(p[5]) * 60 + int(p[6])) / 3600.0
        if (p[7].upper() == "W"): lon = -lon
    except:
        return(None)
    #endtry
    if (lat < -90 or lat > 90 or lon < -180 or lon > 180): return(None)
    return((lat, lon))
#enddef

def geo_get_coder():
    global geo_coder, geo_coder_tried
    if (geo_coder_tried): return(geo_coder)
    geo_coder_tried = True
    try:
        from geopy.geocoders import Nominatim
        geo_coder = Nominatim(user_agent="lispers.net-lisp-sc")
    except:
        geo_coder = None
    #endtry
    return(geo_coder)
#enddef

def geo_place(coords):
    global geo_disabled, geo_last_lookup
    if (geo_disabled): return(None)
    if (coords in geo_cache): return(geo_cache[coords])

    latlon = geo_to_decimal(coords)
    if (latlon == None): return(None)

    coder = geo_get_coder()
    if (coder == None):
        geo_disabled = True
        return(None)
    #endif

    #
    # Respect Nominatim's 1 request/second usage policy.
    #
    import time
    wait = 1.0 - (time.time() - geo_last_lookup)
    if (wait > 0): time.sleep(wait)

    try:
        loc = coder.reverse(latlon, language="en", zoom=10, timeout=8)
    except:
        geo_disabled = True
        return(None)
    #endtry
    geo_last_lookup = time.time()

    place = None
    if (loc):
        a = loc.raw.get("address", {})
        locality = a.get("city") or a.get("town") or a.get("village") or \
            a.get("hamlet")
        parts = [x for x in [locality, a.get("state"), a.get("country")] if x]
        place = ", ".join(parts) if parts else (a.get("county") or loc.address)
    #endif

    geo_cache[coords] = place
    return(place)
#enddef

#------------------------------------------------------------------------------

if ("help" in sys.argv):
    print("Usage: ./sc [<user:pw@host:port> | <host:port> | <host> | help]")
    exit(0)
#endif

user = "root"
pw = ""
host = "localhost"
port = "8080"

#
# Get input from comamnd line, if any. Check site name supplied. That is not
# the URL parameter or an IPv4 or IPv6 EID.
#
site_input = None
if (len(sys.argv) == 3):
    site_input = sys.argv[-1]
    if (site_input.count(".") == 3 or site_input.count(":") == 2):
        site_input = None
    #endif
    if (site_input != None): sys.argv = sys.argv[0:-1]
#endif

#
# First check if EID supplied.
#
eid_input = None
if (len(sys.argv) == 3):
    eid_input = sys.argv[-1]
    for e in eid_input.split("."):
        if (e.isdigit()): continue
        eid_input = None
        break
    #endfor
    if (eid_input == None):
        eid_input = sys.argv[-1]
        for e in eid_input.split(":"):
            if (e == ""): continue
            try:
                int(e, 16)
                continue
            except:
                eid_input = None
                break
            #endtry
        #endfor
    #endif
    if (eid_input != None): sys.argv = sys.argv[0:-1]
#endif

#
# Second get hostname and port number to query.
#
if (len(sys.argv) == 2):
    args = sys.argv[1]
    args = args.split("@")
    if (len(args) == 2):
        userpw = args[0].split(":")
        if (userpw[0] != ""): user = userpw[0]
        if (len(userpw)== 2 and userpw[1] != ""): pw = userpw[1]
        args = args[1]
    else:
        args = args[0]
    #endif
    hostport = args.split(":")
    if (hostport[0] != ""): host = hostport[0]
    if (len(hostport) == 2 and hostport[1] != ""): port = hostport[1]
#endif

curl = ("curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + \
    "api/data/site-cache").format(user, pw, host, port)
curl_sum = ("curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + \
    "api/data/site-cache-summary").format(user, pw, host, port)
ver = ("curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + \
    "api/data/system").format(user, pw, host, port)

#print(curl)
host = bold("{}:{}".format(host, port))

output = getoutput(curl)
if (output == None or output == ""):
    print("No curl output returned on {}".format(host))
    exit(1)
#endif
if (output.find("not-auth") != -1):
    print("Authentication failed on {}".format(host))
    exit(1)
#endif
try:
    site_cache = json.loads(output)
except:
    print("Curl output did not return JSON")
    exit(1)
#endtry

#
# Get site summary info to title each EID set.
#
output = getoutput(curl_sum)
sc_summary = json.loads(output)

sites = {}
for sc in sc_summary:
    c = sc["registrations"][0]["count"]
    r = sc["registrations"][0]["registered-count"]
    sites[sc["site"]] = (c, r)
#endfor

#
# Get hostname from version info query.
#
output = getoutput(ver)
if (output == None or output == ""):
    print("Could not get hostname on {}".format(host))
    exit(1)
#endif
ver = json.loads(output)
hostname = blue(ver["hostname"])

print("\nLISP Map-Server Site-Cache for {}, hostname {}, release {}\n". \
    format(host, hostname, ver["lisp-version"]))

if (len(site_cache) == 0):
    print("Site-cache is empty")
    exit(0)
#endif

found_eid = False
for site in sites:
    if (site_input and site_input != site): continue

    s = bold(site)
    c = sites[site][0]
    r = sites[site][1]
    r = bold(str(r))
    print("Site {}, {} EID entries, {} EIDs registered:".format(s, c, r))

    for sc in site_cache:
        if (sc["registered-rlocs"] == []): continue
        if (sc["site-name"] != site): continue

        eid = sc["eid-prefix"]
        group = sc["group-prefix"] if "group-prefix" in sc else ""
        if (eid_input and (eid + group).find(eid_input) == -1): continue

        found_eid = True
        if ("group-prefix" in sc):
            eid = "({}, {})".format(eid, sc["group-prefix"])
        #endif
        eid = green("[{}]{}".format(sc["instance-id"], eid))
        eid = "  EID {},".format(eid)
        ttl = sc["last-registered"]
        yn = green("registered") if sc["registered"] == "yes" else \
            red("registered")
        uptime = "uptime {}, {}".format(sc["first-registered"], yn)
        lr = timed_out(sc["last-registered"])
        uptime += " since {}".format(lr)
        print(eid, uptime)

        #
        # For RLEs, put RLOC address in red and RLOC name in blue.
        #
        for r in sc["registered-rlocs"]:
            if ("rle" in r):
                rloc = "RLEs: " + color_rles(r["rle"])
            else:
                rloc = "RLOC: " + red(r["address"])
            #endif
            up = r["upriority"]; uw = r["uweight"]
            mp = r["mpriority"]; mw = r["mweight"]
            p = "up/uw {}/{} mp/mw {}/{}".format(up, uw, mp, mw)
            rn = ", " + blue(r["rloc-name"]) if "rloc-name" in r else ""
            rloc_line = "    {}, uptime {}, {}{}".format(rloc, r["uptime"], p,
                rn)
            print(rloc_line)
            if ("geo" in r):
                # Align "geo:" under the RLOC's IP address ("    RLOC: " = 10
                # columns), matching the iOS lig / lisp-lig.py layout. Append the
                # reverse-geocoded place name in parens when it resolves.
                geo_str = orange(r["geo"])
                place = geo_place(r["geo"])
                if (place): geo_str += " ({})".format(place)
                print("          geo: {}".format(geo_str))
            #endif
        #endfor
        print()
    #endfor
#endfor

#
# If EID specified but not found, return one line message.
#
if (eid_input and found_eid == False):
    print("EID {} not in site-cache".format(green(eid_input)))
#endif

exit(0)

#------------------------------------------------------------------------------


