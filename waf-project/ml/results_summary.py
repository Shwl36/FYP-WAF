"""
results_summary.py
------------------
Reads ml/data/results.csv and computes detection rate and false positive
rate across all evaluation runs.

Run this after filling in results.csv with your evaluation data.

Usage:
    python3 ml/results_summary.py

Remove this script after evaluation is complete.
"""

importos
importsys
importcsv





RESULTS_PATH=os.path.join(
os.path.dirname(os.path.abspath(__file__)),
"data",
"results.csv",
)


CATEGORY_NORMAL="normal"
CATEGORY_LIKES="likes"
CATEGORY_CHATBOT="chatbot"

ATTACK_CATEGORIES=[CATEGORY_LIKES,CATEGORY_CHATBOT]









deffind_results_file():
    path=os.path.normpath(RESULTS_PATH)

ifnotos.path.isfile(path):
        print(f"[ERROR] Results file not found: {path}")
print("        Run Task 4 to create the template, then fill in your evaluation data.")
sys.exit(1)

returnpath













defload_results(path):
    rows=[]

withopen(path,newline="",encoding="utf-8")asf:
        reader=csv.DictReader(f)

forrowinreader:

            ifnotrow["detected"].strip():
                continue
rows.append(row)

returnrows




















defcompute_stats(category_rows):
    total=len(category_rows)
detected=sum(1forrincategory_rowsifr["detected"].strip().lower()=="yes")

rate=round(detected/total*100,1)iftotal>0else0.0


scores=[]
forrincategory_rows:
        ifr["detected"].strip().lower()=="yes":
            score_str=r["anomaly_score"].strip()
ifscore_str:
                try:
                    scores.append(float(score_str))
exceptValueError:
                    pass

avg_score=round(sum(scores)/len(scores),6)ifscoreselseNone

return{
"total":total,
"detected":detected,
"rate":rate,
"avg_score":avg_score,
}














defprint_summary(stats):
    line="="*55

print()
print(line)
print("  WAF Method 3 — Evaluation Results Summary")
print(line)
print()


header=f"  {'Category':<12}  {'Runs':>5}  {'Detected':>9}  {'Rate':>7}  {'Avg Score'}"
divider=f"  {'-'*12}  {'-'*5}  {'-'*9}  {'-'*7}  {'-'*10}"

print(header)
print(divider)

all_categories=[CATEGORY_NORMAL]+ATTACK_CATEGORIES

forcatinall_categories:
        ifcatnotinstats:
            continue

s=stats[cat]
avg_str=f"{s['avg_score']:.6f}"ifs["avg_score"]isnotNoneelse"n/a"

print(
f"  {cat:<12}  "
f"{s['total']:>5}  "
f"{s['detected']:>9}  "
f"{s['rate']:>6.1f}%  "
f"{avg_str}"
)

print()


ifCATEGORY_NORMALinstats:
        fp=stats[CATEGORY_NORMAL]
print(f"  False Positive Rate    : {fp['rate']:>5.1f}%"
f"  ({fp['detected']}/{fp['total']} normal runs flagged as anomaly)")


total_attack_runs=0
total_attack_detected=0

forcatinATTACK_CATEGORIES:
        ifcatinstats:
            total_attack_runs+=stats[cat]["total"]
total_attack_detected+=stats[cat]["detected"]

iftotal_attack_runs>0:
        overall_rate=round(total_attack_detected/total_attack_runs*100,1)
print(f"  Overall Detection Rate : {overall_rate:>5.1f}%"
f"  ({total_attack_detected}/{total_attack_runs} attack runs detected)")

print()
print(line)
print()










defmain():

    path=find_results_file()


rows=load_results(path)

ifnotrows:
        print("[WARN] No completed rows found in results.csv.")
print("       Fill in the 'detected' column for at least one run, then re-run.")
sys.exit(0)

print(f"[OK] Loaded {len(rows)} completed row(s) from results.csv")



split={
CATEGORY_NORMAL:[rforrinrowsifr["category"].strip()==CATEGORY_NORMAL],
CATEGORY_LIKES:[rforrinrowsifr["category"].strip()==CATEGORY_LIKES],
CATEGORY_CHATBOT:[rforrinrowsifr["category"].strip()==CATEGORY_CHATBOT],
}


stats={}
forcat,cat_rowsinsplit.items():
        ifcat_rows:
            stats[cat]=compute_stats(cat_rows)


print_summary(stats)


if__name__=="__main__":
    main()
