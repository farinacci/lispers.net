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
standard_library . install_aliases ( )
from subprocess import getoutput
import sys
import json
if 64 - 64: i11iIiiIii
if 65 - 65: O0 / iIii1I11I1II1 % OoooooooOO - i1IIi
if 73 - 73: II111iiii
def IiII1IiiIiI1 ( string ) :
 return ( "\033[92m" + string + "\033[0m" )
 if 40 - 40: oo * OoO0O00
 if 2 - 2: ooOO00oOo % oOo0O0Ooo * Ooo00oOo00o . oOoO0oo0OOOo + iiiiIi11i
def Ii1I ( string ) :
 return ( "\033[32;1m" + string + "\033[0m" )
 if 48 - 48: iII111i % IiII + I1Ii111 / ooOoO0o * o00O0oo
 if 97 - 97: oO0o0ooO0 - IIII / Ooo00oOo00o - oO0o0ooO0
def II1i ( string ) :
 return ( "\033[91m" + string + "\033[0m" )
 if 32 - 32: oOo0O0Ooo . IIII * i1IIi . oO0o0ooO0 / o00O0oo
 if 88 - 88: ooOoO0o . iiiiIi11i % IIII
def ooO0oooOoO0 ( string ) :
 return ( "\033[94m" + string + "\033[0m" )
 if 21 - 21: oOo0O0Ooo / ooOoO0o * ooOO00oOo . II111iiii
 if 1 - 1: II111iiii - oOoO0oo0OOOo % i11iIiiIii + o00O0oo . oO0o0ooO0
def Oooo0000 ( string ) :
 if 22 - 22: I1Ii111 . o00O0oo
 if 41 - 41: oO0o0ooO0 . IIII * o00O0oo % i11iIiiIii
 return ( "\033[38;5;208m" + string + "\033[0m" )
 if 74 - 74: ooOoO0o * o00O0oo
 if 82 - 82: iIii1I11I1II1 % o00O0oo
def oOo0oooo00o ( string ) :
 oO0o0o0ooO0oO = string . replace ( "\033[94m" , "" )
 oO0o0o0ooO0oO = oO0o0o0ooO0oO . replace ( "\033[0m" , "" )
 return ( oO0o0o0ooO0oO )
 if 52 - 52: II111iiii - i11iIiiIii % oO0o0ooO0
 if 54 - 54: iII111i % O0 + oo - ooOoO0o / IiII
def iIiiI1 ( string ) :
 return ( "\033[1m" + string + "\033[0m" )
 if 68 - 68: oo - i11iIiiIii - ooOO00oOo / iII111i - ooOO00oOo + i1IIi
 if 48 - 48: OoooooooOO % Ooo00oOo00o . oo - I1Ii111 % i1IIi % OoooooooOO
def i1iIIi1 ( string ) :
 oO0o0o0ooO0oO = string . replace ( "\033[1m" , "" )
 oO0o0o0ooO0oO = oO0o0o0ooO0oO . replace ( "\033[0m" , "" )
 return ( oO0o0o0ooO0oO )
 if 50 - 50: i11iIiiIii - I1Ii111
 if 78 - 78: ooOO00oOo
def Iii1I111 ( string ) :
 oO0o0o0ooO0oO = oOo0oooo00o ( string )
 oO0o0o0ooO0oO = i1iIIi1 ( oO0o0o0ooO0oO )
 return ( oO0o0o0ooO0oO )
 if 60 - 60: iiiiIi11i * Ooo00oOo00o % Ooo00oOo00o % IiII * II111iiii + i1IIi
 if 64 - 64: iiiiIi11i - O0 / II111iiii / Ooo00oOo00o / iIii1I11I1II1
def IiIIIiI1I1 ( ts ) :
 if ( ts . find ( "days" ) != - 1 ) : return ( iIiiI1 ( II1i ( ts ) ) )
 OoO000 , IIiiIiI1 , oO0o0o0ooO0oO = ts . split ( ":" )
 if ( int ( OoO000 ) != 0 ) : return ( iIiiI1 ( II1i ( ts ) ) )
 if ( int ( IIiiIiI1 ) >= 3 ) : return ( iIiiI1 ( II1i ( ts ) ) )
 return ( ts )
 if 41 - 41: oOo0O0Ooo
 if 13 - 13: OoO0O00 . i11iIiiIii - iIii1I11I1II1 - oOo0O0Ooo
def ii1I ( rles ) :
 rles = Iii1I111 ( rles )
 rles = rles . split ( "," )
 OooO0 = ""
 for II11iiii1Ii in rles :
  OO0o = II11iiii1Ii . find ( "(" )
  OooO0 += II1i ( II11iiii1Ii [ 0 : OO0o ] )
  Ooo = II11iiii1Ii . find ( ")" )
  O0o0Oo = ooO0oooOoO0 ( II11iiii1Ii [ OO0o + 1 : Ooo ] )
  OooO0 += "({})," . format ( O0o0Oo )
  if 78 - 78: iIii1I11I1II1 - I1Ii111 * ooOO00oOo + Ooo00oOo00o + ooOoO0o + ooOoO0o
 OooO0 = OooO0 [ 0 : - 1 ]
 return ( OooO0 )
 if 11 - 11: ooOoO0o - ooOO00oOo % IIII % ooOoO0o / oOo0O0Ooo - ooOO00oOo
 if 74 - 74: ooOoO0o * O0
 if 89 - 89: iiiiIi11i + OoO0O00
 if 3 - 3: i1IIi / oo % IiII * i11iIiiIii / O0 * IiII
 if 49 - 49: iiiiIi11i % I1Ii111 + i1IIi . oo % oOoO0oo0OOOo
 if 48 - 48: IiII + IiII / II111iiii / iIii1I11I1II1
 if 20 - 20: Ooo00oOo00o
 if 77 - 77: oOo0O0Ooo / IiII
 if 98 - 98: iIii1I11I1II1 / i1IIi / i11iIiiIii / Ooo00oOo00o
 if 28 - 28: iII111i - o00O0oo . o00O0oo + oOo0O0Ooo - OoooooooOO + O0
 if 95 - 95: ooOO00oOo % iiiiIi11i . O0
I1i1I = { }
oOO00oOO = None
OoOo = False
iI = False
o00O = 0
if 69 - 69: iiiiIi11i % oO0o0ooO0 - Ooo00oOo00o + oO0o0ooO0 - O0 % OoooooooOO
def Iii111II ( coords ) :
 if 9 - 9: ooOO00oOo
 if 33 - 33: IIII . ooOoO0o
 if 58 - 58: iII111i * i11iIiiIii / oOo0O0Ooo % oO0o0ooO0 - oOoO0oo0OOOo / iiiiIi11i
 if 50 - 50: oo
 Ii1i11IIii1I = coords . split ( "/" ) [ 0 ]
 OOOoO0O0o = Ii1i11IIii1I . split ( "-" )
 if ( len ( OOOoO0O0o ) < 8 ) : return ( None )
 try :
  O0o0Ooo = int ( OOOoO0O0o [ 0 ] ) + ( int ( OOOoO0O0o [ 1 ] ) * 60 + int ( OOOoO0O0o [ 2 ] ) ) / 3600.0
  if ( OOOoO0O0o [ 3 ] . upper ( ) == "S" ) : O0o0Ooo = - O0o0Ooo
  O00 = int ( OOOoO0O0o [ 4 ] ) + ( int ( OOOoO0O0o [ 5 ] ) * 60 + int ( OOOoO0O0o [ 6 ] ) ) / 3600.0
  if ( OOOoO0O0o [ 7 ] . upper ( ) == "W" ) : O00 = - O00
 except :
  return ( None )
  if 47 - 47: ooOoO0o
 if ( O0o0Ooo < - 90 or O0o0Ooo > 90 or O00 < - 180 or O00 > 180 ) : return ( None )
 return ( ( O0o0Ooo , O00 ) )
 if 50 - 50: II111iiii - IIII * oOoO0oo0OOOo / oO0o0ooO0 + Ooo00oOo00o
 if 88 - 88: I1Ii111 / oO0o0ooO0 + ooOoO0o - II111iiii / IIII - oOo0O0Ooo
def IIIIii ( ) :
 global oOO00oOO , OoOo
 if ( OoOo ) : return ( oOO00oOO )
 OoOo = True
 try :
  from geopy . geocoders import Nominatim
  oOO00oOO = Nominatim ( user_agent = "lispers.net-lisp-sc" )
 except :
  oOO00oOO = None
  if 70 - 70: I1Ii111 / IiII . ooOoO0o % OoO0O00
 return ( oOO00oOO )
 if 67 - 67: oOo0O0Ooo * Ooo00oOo00o . o00O0oo - ooOO00oOo * Ooo00oOo00o
 if 46 - 46: iII111i + oOo0O0Ooo . oo * iiiiIi11i % o00O0oo
def Oo000o ( coords ) :
 global iI , o00O
 if ( iI ) : return ( None )
 if ( coords in I1i1I ) : return ( I1i1I [ coords ] )
 if 7 - 7: IIII * ooOO00oOo % iiiiIi11i . o00O0oo
 Ii1iIiII1ii1 = Iii111II ( coords )
 if ( Ii1iIiII1ii1 == None ) : return ( None )
 if 62 - 62: iIii1I11I1II1 * oOo0O0Ooo
 i1 = IIIIii ( )
 if ( i1 == None ) :
  iI = True
  return ( None )
  if 91 - 91: ooOO00oOo . oOoO0oo0OOOo + ooOO00oOo - ooOoO0o / OoooooooOO
  if 39 - 39: oOoO0oo0OOOo / IIII - II111iiii
  if 98 - 98: oOoO0oo0OOOo / IiII % iiiiIi11i . oOo0O0Ooo
  if 91 - 91: iiiiIi11i % OoO0O00
  if 64 - 64: IiII % ooOoO0o - oO0o0ooO0 - iiiiIi11i
 import time
 i1ii1iiI = 1.0 - ( time . time ( ) - o00O )
 if ( i1ii1iiI > 0 ) : time . sleep ( i1ii1iiI )
 if 98 - 98: ooOoO0o * ooOoO0o / ooOoO0o + IiII
 try :
  ii111111I1iII = i1 . reverse ( Ii1iIiII1ii1 , language = "en" , zoom = 10 , timeout = 8 )
 except :
  iI = True
  return ( None )
  if 68 - 68: ooOoO0o - iIii1I11I1II1 * i11iIiiIii / oOoO0oo0OOOo * oO0o0ooO0
 o00O = time . time ( )
 if 23 - 23: ooOoO0o
 oo0oOo = None
 if ( ii111111I1iII ) :
  o000O0o = ii111111I1iII . raw . get ( "address" , { } )
  iI1iII1 = o000O0o . get ( "city" ) or o000O0o . get ( "town" ) or o000O0o . get ( "village" ) or o000O0o . get ( "hamlet" )
  if 86 - 86: iII111i
  OOoo0O = [ Oo0ooOo0o for Oo0ooOo0o in [ iI1iII1 , o000O0o . get ( "state" ) , o000O0o . get ( "country" ) ] if Oo0ooOo0o ]
  oo0oOo = ", " . join ( OOoo0O ) if OOoo0O else ( o000O0o . get ( "county" ) or ii111111I1iII . address )
  if 22 - 22: iIii1I11I1II1 / i11iIiiIii * iIii1I11I1II1 * II111iiii . iII111i / i11iIiiIii
  if 2 - 2: oo / O0 / Ooo00oOo00o % oOo0O0Ooo % I1Ii111
 I1i1I [ coords ] = oo0oOo
 return ( oo0oOo )
 if 52 - 52: Ooo00oOo00o
 if 95 - 95: I1Ii111
 if 87 - 87: IIII + oOo0O0Ooo . iII111i + oOo0O0Ooo
 if 91 - 91: O0
if ( "help" in sys . argv ) :
 print ( "Usage: ./sc [<user:pw@host:port> | <host:port> | <host> | help]" )
 exit ( 0 )
 if 61 - 61: II111iiii
 if 64 - 64: IIII / oOo0O0Ooo - O0 - IiII
O0oOoOOOoOO = "root"
ii1ii11IIIiiI = ""
O00OOOoOoo0O = "localhost"
O000OOo00oo = "8080"
if 71 - 71: i11iIiiIii + o00O0oo
if 57 - 57: iiiiIi11i . IiII . i1IIi
if 42 - 42: IiII + oOoO0oo0OOOo % O0
if 6 - 6: iiiiIi11i
if 68 - 68: oOo0O0Ooo - ooOO00oOo
IIi = None
if ( len ( sys . argv ) == 3 ) :
 IIi = sys . argv [ - 1 ]
 if ( IIi . count ( "." ) == 3 or IIi . count ( ":" ) == 2 ) :
  IIi = None
  if 68 - 68: i11iIiiIii % oOoO0oo0OOOo + i11iIiiIii
 if ( IIi != None ) : sys . argv = sys . argv [ 0 : - 1 ]
 if 31 - 31: II111iiii . oo
 if 1 - 1: OoO0O00 / Ooo00oOo00o % ooOoO0o * o00O0oo . i11iIiiIii
 if 2 - 2: oOoO0oo0OOOo * IiII - iIii1I11I1II1 + oo . iiiiIi11i % ooOoO0o
 if 92 - 92: ooOoO0o
 if 25 - 25: OoO0O00 - oo / OoooooooOO / Ooo00oOo00o
II111iiiI1Ii = None
if ( len ( sys . argv ) == 3 ) :
 II111iiiI1Ii = sys . argv [ - 1 ]
 for o0O0OOO0Ooo in II111iiiI1Ii . split ( "." ) :
  if ( o0O0OOO0Ooo . isdigit ( ) ) : continue
  II111iiiI1Ii = None
  break
  if 45 - 45: O0 / Ooo00oOo00o
 if ( II111iiiI1Ii == None ) :
  II111iiiI1Ii = sys . argv [ - 1 ]
  for o0O0OOO0Ooo in II111iiiI1Ii . split ( ":" ) :
   if ( o0O0OOO0Ooo == "" ) : continue
   try :
    int ( o0O0OOO0Ooo , 16 )
    continue
   except :
    II111iiiI1Ii = None
    break
    if 32 - 32: ooOoO0o . o00O0oo . o00O0oo
    if 62 - 62: oOoO0oo0OOOo + o00O0oo % ooOoO0o + iII111i
    if 33 - 33: O0 . o00O0oo . oo
 if ( II111iiiI1Ii != None ) : sys . argv = sys . argv [ 0 : - 1 ]
 if 72 - 72: i1IIi / ooOO00oOo + OoooooooOO - OoO0O00
 if 29 - 29: oOoO0oo0OOOo + iiiiIi11i % O0
 if 10 - 10: IiII / oO0o0ooO0 - oo * iIii1I11I1II1 - oo
 if 97 - 97: oOoO0oo0OOOo + oo * I1Ii111 + iII111i % ooOoO0o
 if 74 - 74: iiiiIi11i - OoO0O00 + OoooooooOO + oO0o0ooO0 / oOo0O0Ooo
if ( len ( sys . argv ) == 2 ) :
 i1I1iI1iIi111i = sys . argv [ 1 ]
 i1I1iI1iIi111i = i1I1iI1iIi111i . split ( "@" )
 if ( len ( i1I1iI1iIi111i ) == 2 ) :
  iiIi1IIi1I = i1I1iI1iIi111i [ 0 ] . split ( ":" )
  if ( iiIi1IIi1I [ 0 ] != "" ) : O0oOoOOOoOO = iiIi1IIi1I [ 0 ]
  if ( len ( iiIi1IIi1I ) == 2 and iiIi1IIi1I [ 1 ] != "" ) : ii1ii11IIIiiI = iiIi1IIi1I [ 1 ]
  i1I1iI1iIi111i = i1I1iI1iIi111i [ 1 ]
 else :
  i1I1iI1iIi111i = i1I1iI1iIi111i [ 0 ]
  if 84 - 84: IIII * II111iiii + OoO0O00
 O0ooO0Oo00o = i1I1iI1iIi111i . split ( ":" )
 if ( O0ooO0Oo00o [ 0 ] != "" ) : O00OOOoOoo0O = O0ooO0Oo00o [ 0 ]
 if ( len ( O0ooO0Oo00o ) == 2 and O0ooO0Oo00o [ 1 ] != "" ) : O000OOo00oo = O0ooO0Oo00o [ 1 ]
 if 77 - 77: iIii1I11I1II1 * ooOO00oOo
 if 95 - 95: oo + i11iIiiIii
I1Ii = ( "curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + "api/data/site-cache" ) . format ( O0oOoOOOoOO , ii1ii11IIIiiI , O00OOOoOoo0O , O000OOo00oo )
if 94 - 94: I1Ii111 - II111iiii . iII111i % IiII . i11iIiiIii + O0
I1IiiiiI = ( "curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + "api/data/site-cache-summary" ) . format ( O0oOoOOOoOO , ii1ii11IIIiiI , O00OOOoOoo0O , O000OOo00oo )
if 80 - 80: oO0o0ooO0 . i11iIiiIii - Ooo00oOo00o
iIiIIi1 = ( "curl --silent --insecure -u {}:{} https://{}:{}/lisp/" + "api/data/system" ) . format ( O0oOoOOOoOO , ii1ii11IIIiiI , O00OOOoOoo0O , O000OOo00oo )
if 7 - 7: IIII - OoO0O00 - iiiiIi11i + IIII
if 26 - 26: I1Ii111
if 35 - 35: I1Ii111 - oo % Ooo00oOo00o . OoooooooOO % I1Ii111
O00OOOoOoo0O = iIiiI1 ( "{}:{}" . format ( O00OOOoOoo0O , O000OOo00oo ) )
if 47 - 47: ooOoO0o - I1Ii111 . II111iiii + OoooooooOO . i11iIiiIii
OOo0oO00ooO00 = getoutput ( I1Ii )
if ( OOo0oO00ooO00 == None or OOo0oO00ooO00 == "" ) :
 print ( "No curl output returned on {}" . format ( O00OOOoOoo0O ) )
 exit ( 1 )
 if 90 - 90: oOo0O0Ooo * oO0o0ooO0 + Ooo00oOo00o
if ( OOo0oO00ooO00 . find ( "not-auth" ) != - 1 ) :
 print ( "Authentication failed on {}" . format ( O00OOOoOoo0O ) )
 exit ( 1 )
 if 81 - 81: iiiiIi11i . Ooo00oOo00o % O0 / oo - iiiiIi11i
try :
 Ii1I1i = json . loads ( OOo0oO00ooO00 )
except :
 print ( "Curl output did not return JSON" )
 exit ( 1 )
 if 99 - 99: iiiiIi11i . ooOoO0o + IIII % iiiiIi11i . i11iIiiIii % O0
 if 78 - 78: oOoO0oo0OOOo + iII111i - oO0o0ooO0
 if 38 - 38: Ooo00oOo00o - iiiiIi11i + iIii1I11I1II1 / oOo0O0Ooo % OoO0O00
 if 57 - 57: ooOO00oOo / IIII
 if 29 - 29: iIii1I11I1II1 + oOo0O0Ooo * ooOO00oOo * iII111i . oo * oo
OOo0oO00ooO00 = getoutput ( I1IiiiiI )
I111I1Iiii1i = json . loads ( OOo0oO00ooO00 )
if 56 - 56: oOoO0oo0OOOo % O0 - oo
O00o0OO0 = { }
for IIi1I1iiiii in I111I1Iiii1i :
 o00oOOooOOo0o = IIi1I1iiiii [ "registrations" ] [ 0 ] [ "count" ]
 O0O0ooOOO = IIi1I1iiiii [ "registrations" ] [ 0 ] [ "registered-count" ]
 O00o0OO0 [ IIi1I1iiiii [ "site" ] ] = ( o00oOOooOOo0o , O0O0ooOOO )
 if 77 - 77: oOo0O0Ooo - II111iiii - IIII
 if 49 - 49: II111iiii % O0 . oOo0O0Ooo + iiiiIi11i / oo
 if 72 - 72: IIII * OoO0O00 . oo - II111iiii + i1IIi
 if 10 - 10: iiiiIi11i + i1IIi
 if 87 - 87: oo
OOo0oO00ooO00 = getoutput ( iIiIIi1 )
if ( OOo0oO00ooO00 == None or OOo0oO00ooO00 == "" ) :
 print ( "Could not get hostname on {}" . format ( O00OOOoOoo0O ) )
 exit ( 1 )
 if 58 - 58: oOo0O0Ooo % Ooo00oOo00o
iIiIIi1 = json . loads ( OOo0oO00ooO00 )
i1OOoO = ooO0oooOoO0 ( iIiIIi1 [ "hostname" ] )
if 89 - 89: Ooo00oOo00o + ooOO00oOo * IiII * I1Ii111
print ( "\nLISP Map-Server Site-Cache for {}, hostname {}, release {}\n" . format ( O00OOOoOoo0O , i1OOoO , iIiIIi1 [ "lisp-version" ] ) )
if 37 - 37: OoooooooOO - O0 - Ooo00oOo00o
if 77 - 77: iII111i * iIii1I11I1II1
if ( len ( Ii1I1i ) == 0 ) :
 print ( "Site-cache is empty" )
 exit ( 0 )
 if 98 - 98: oo % I1Ii111 * OoooooooOO
 if 51 - 51: iIii1I11I1II1 . oOo0O0Ooo / iiiiIi11i + Ooo00oOo00o
I11 = False
for iI1i1I11I11 in O00o0OO0 :
 if ( IIi and IIi != iI1i1I11I11 ) : continue
 if 69 - 69: oOo0O0Ooo
 oO0o0o0ooO0oO = iIiiI1 ( iI1i1I11I11 )
 o00oOOooOOo0o = O00o0OO0 [ iI1i1I11I11 ] [ 0 ]
 O0O0ooOOO = O00o0OO0 [ iI1i1I11I11 ] [ 1 ]
 O0O0ooOOO = iIiiI1 ( str ( O0O0ooOOO ) )
 print ( "Site {}, {} EID entries, {} EIDs registered:" . format ( oO0o0o0ooO0oO , o00oOOooOOo0o , O0O0ooOOO ) )
 if 97 - 97: oOoO0oo0OOOo % oOoO0oo0OOOo % iiiiIi11i / ooOoO0o - iIii1I11I1II1
 for IIi1I1iiiii in Ii1I1i :
  if ( IIi1I1iiiii [ "registered-rlocs" ] == [ ] ) : continue
  if ( IIi1I1iiiii [ "site-name" ] != iI1i1I11I11 ) : continue
  if 69 - 69: oO0o0ooO0
  ii1I1 = IIi1I1iiiii [ "eid-prefix" ]
  OooooOOoo0 = IIi1I1iiiii [ "group-prefix" ] if "group-prefix" in IIi1I1iiiii else ""
  if ( II111iiiI1Ii and ( ii1I1 + OooooOOoo0 ) . find ( II111iiiI1Ii ) == - 1 ) : continue
  if 35 - 35: IiII % iII111i - iiiiIi11i
  I11 = True
  if ( "group-prefix" in IIi1I1iiiii ) :
   ii1I1 = "({}, {})" . format ( ii1I1 , IIi1I1iiiii [ "group-prefix" ] )
   if 20 - 20: i1IIi - IIII
  ii1I1 = IiII1IiiIiI1 ( "[{}]{}" . format ( IIi1I1iiiii [ "instance-id" ] , ii1I1 ) )
  ii1I1 = "  EID {}," . format ( ii1I1 )
  i1iI = IIi1I1iiiii [ "last-registered" ]
  Oo0O0 = IiII1IiiIiI1 ( "registered" ) if IIi1I1iiiii [ "registered" ] == "yes" else II1i ( "registered" )
  if 82 - 82: II111iiii % IiII / ooOO00oOo + oOo0O0Ooo / Ooo00oOo00o / oO0o0ooO0
  oOo0OOoO0 = "uptime {}, {}" . format ( IIi1I1iiiii [ "first-registered" ] , Oo0O0 )
  II = IiIIIiI1I1 ( IIi1I1iiiii [ "last-registered" ] )
  oOo0OOoO0 += " since {}" . format ( II )
  print ( ii1I1 , oOo0OOoO0 )
  if 93 - 93: o00O0oo * OoooooooOO + IIII
  if 33 - 33: O0 * Ooo00oOo00o - oO0o0ooO0 % oO0o0ooO0
  if 18 - 18: oO0o0ooO0 / OoO0O00 * oO0o0ooO0 + oO0o0ooO0 * i11iIiiIii * oOoO0oo0OOOo
  if 11 - 11: IIII / oOo0O0Ooo - o00O0oo * OoooooooOO + OoooooooOO . oOo0O0Ooo
  for O0O0ooOOO in IIi1I1iiiii [ "registered-rlocs" ] :
   if ( "rle" in O0O0ooOOO ) :
    i1I1i111Ii = "RLEs: " + ii1I ( O0O0ooOOO [ "rle" ] )
   else :
    i1I1i111Ii = "RLOC: " + II1i ( O0O0ooOOO [ "address" ] )
    if 67 - 67: oo . i1IIi
   i1i1iI1iiiI = O0O0ooOOO [ "upriority" ] ; Ooo0oOooo0 = O0O0ooOOO [ "uweight" ]
   oOOOoo00 = O0O0ooOOO [ "mpriority" ] ; iiIiIIIiiI = O0O0ooOOO [ "mweight" ]
   OOOoO0O0o = "up/uw {}/{} mp/mw {}/{}" . format ( i1i1iI1iiiI , Ooo0oOooo0 , oOOOoo00 , iiIiIIIiiI )
   O0o0Oo = ", " + ooO0oooOoO0 ( O0O0ooOOO [ "rloc-name" ] ) if "rloc-name" in O0O0ooOOO else ""
   iiI1IIIi = "    {}, uptime {}, {}{}" . format ( i1I1i111Ii , O0O0ooOOO [ "uptime" ] , OOOoO0O0o ,
 O0o0Oo )
   print ( iiI1IIIi )
   if ( "geo" in O0O0ooOOO ) :
    if 47 - 47: OoO0O00 % IiII % i11iIiiIii - O0 + IIII
    if 94 - 94: oO0o0ooO0
    if 4 - 4: I1Ii111 % iiiiIi11i * ooOO00oOo
    o0O0OOOOoOO0 = Oooo0000 ( O0O0ooOOO [ "geo" ] )
    oo0oOo = Oo000o ( O0O0ooOOO [ "geo" ] )
    if ( oo0oOo ) : o0O0OOOOoOO0 += " ({})" . format ( oo0oOo )
    print ( "          geo: {}" . format ( o0O0OOOOoOO0 ) )
    if 23 - 23: i11iIiiIii
    if 30 - 30: Ooo00oOo00o - i1IIi % II111iiii + IiII * iIii1I11I1II1
  print ( )
  if 81 - 81: o00O0oo % i1IIi . iIii1I11I1II1
  if 4 - 4: i11iIiiIii % ooOO00oOo % i1IIi / o00O0oo
  if 6 - 6: ooOoO0o / oo % iII111i - oo
  if 31 - 31: iII111i
  if 23 - 23: oO0o0ooO0 . o00O0oo
  if 92 - 92: oOo0O0Ooo + oO0o0ooO0 * I1Ii111 % oo
if ( II111iiiI1Ii and I11 == False ) :
 print ( "EID {} not in site-cache" . format ( IiII1IiiIiI1 ( II111iiiI1Ii ) ) )
 if 42 - 42: OoO0O00
 if 76 - 76: oo * ooOoO0o % oO0o0ooO0
exit ( 0 )
if 57 - 57: iIii1I11I1II1 - i1IIi / oO0o0ooO0 - O0 * OoooooooOO % II111iiii
if 68 - 68: OoooooooOO * IiII % oOo0O0Ooo - o00O0oo
if 34 - 34: oO0o0ooO0 . iIii1I11I1II1 * oOo0O0Ooo * iiiiIi11i / oO0o0ooO0 / oOoO0oo0OOOo
if 78 - 78: OoO0O00 - Ooo00oOo00o / oOo0O0Ooo
# dd678faae9ac167bc83abf78e5cb2f3f0688d3a3
