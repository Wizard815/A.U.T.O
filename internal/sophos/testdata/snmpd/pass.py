#!/usr/bin/env python3
import sys
B=".1.3.6.1.4.1.2604.5.1"
t={}
def s(o,typ,v): t[o]=(typ,v)
s(B+".1.1.0","string","FellasWall"); s(B+".1.2.0","string","SFVH"); s(B+".1.3.0","string","SFOS 21.5.1 MR-1-Build261"); s(B+".1.6.0","string","9.17.48")
s(B+".2.2.0","timeticks","7200000"); s(B+".2.4.2.0","integer","6"); s(B+".2.5.2.0","integer","93"); s(B+".2.5.4.0","integer","0"); s(B+".9.2.0","integer","0")
for i in range(1,22): s(B+".3.%d.0"%i,"integer","5" if i==10 else "3")
for i in range(1,10):
    s(B+".5.%d.1.0"%i,"integer","3"); s(B+".5.%d.2.0"%i,"string","Jan 05 2027" if i==3 else "Dec 31 2999")
s(B+".6.1.1.1.2.1","string","home-to-cabin"); s(B+".6.1.1.1.9.1","integer","0"); s(B+".6.1.1.1.10.1","integer","1")
def key(o): return [int(x) for x in o.strip(".").split(".")]
keys=sorted(t,key=key)
mode,oid=sys.argv[1],sys.argv[2]
if mode=="-g":
    if oid in t: print(oid); print(t[oid][0]); print(t[oid][1])
elif mode=="-n":
    for k in keys:
        if key(k)>key(oid): print(k); print(t[k][0]); print(t[k][1]); break
