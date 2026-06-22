"""
log_parser.py
-------------
Reads logs/error.log and extracts all [WAF-ML] ANOMALY DETECTED lines
into a clean readable table.

Used during evaluation to check whether an attack run was detected
without having to manually search through the raw log file.

Usage:
    python3 ml/log_parser.py           -- show all anomalies in log
    python3 ml/log_parser.py --recent  -- show only last 10 minutes

Remove this script after evaluation is complete.
"""

importos
importre
importsys
importargparse
fromdatetimeimportdatetime,timedelta







LOG_PATH=os.path.join(
os.path.dirname(os.path.abspath(__file__)),
"..",
"logs",
"error.log",
)









deffind_log_file():
    path=os.path.normpath(LOG_PATH)

ifnotos.path.isfile(path):
        print(f"[ERROR] Log file not found: {path}")
print("        Make sure the WAF container is running and has served at least one request.")
sys.exit(1)

returnpath


















defparse_log_line(line):


    ts_match=re.search(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})",line)



sk_match=re.search(r"session_key=([^\s|]+)",line)



sc_match=re.search(r"score=(-?[\d.]+)",line)


ia_match=re.search(r"is_anomaly=(true|false)",line)


ifnotts_matchornotsk_matchornotsc_matchornotia_match:
        returnNone

return{
"timestamp":ts_match.group(1),
"session_key":sk_match.group(1),
"score":sc_match.group(1),
"is_anomaly":ia_match.group(1),
}













defread_anomalies(log_path):
    entries=[]

withopen(log_path,"r",encoding="utf-8",errors="replace")asf:
        forlineinf:
            if"[WAF-ML] ANOMALY DETECTED"notinline:
                continue

entry=parse_log_line(line)
ifentryisnotNone:
                entries.append(entry)

returnentries
















deffilter_recent(entries,minutes=10):
    cutoff=datetime.now()-timedelta(minutes=minutes)
recent=[]

forentryinentries:
        try:

            ts=datetime.strptime(entry["timestamp"],"%Y/%m/%d %H:%M:%S")
ifts>=cutoff:
                recent.append(entry)
exceptValueError:

            continue

returnrecent














defprint_table(entries):
    ifnotentries:
        print("  (no anomalies found)")
return


header=f"  {'#':<4}  {'Timestamp':<19}  {'Session Key':<20}  {'Score':<10}  {'Is Anomaly'}"
divider=f"  {'-'*4}  {'-'*19}  {'-'*20}  {'-'*10}  {'-'*10}"

print(header)
print(divider)

fori,entryinenumerate(entries,start=1):
        print(
f"  {i:<4}  "
f"{entry['timestamp']:<19}  "
f"{entry['session_key']:<20}  "
f"{entry['score']:<10}  "
f"{entry['is_anomaly']}"
)









defmain():
    parser=argparse.ArgumentParser(
description="Extract [WAF-ML] ANOMALY DETECTED lines from WAF error.log"
)
parser.add_argument(
"--recent",
action="store_true",
help="Show only anomalies from the last 10 minutes",
)
args=parser.parse_args()


log_path=find_log_file()


all_entries=read_anomalies(log_path)


ifargs.recent:
        entries=filter_recent(all_entries,minutes=10)
label="anomalies from the last 10 minutes"
else:
        entries=all_entries
label="anomalies in log"


print()
print(f"[WAF-ML] Log Parser — {label}")
print(f"Log file : {log_path}")
print()

print_table(entries)


print()
print(f"  Total : {len(entries)} anomaly detection(s) found")

ifargs.recentandlen(all_entries)>len(entries):
        print(f"  Note  : {len(all_entries)} total in full log "
f"({len(all_entries)-len(entries)} from earlier runs)")

print()


if__name__=="__main__":
    main()
