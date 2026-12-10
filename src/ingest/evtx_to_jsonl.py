import json
import sys
from evtx import PyEvtxParser

def convert(src: str,dst: str) ->int:
	parser=PyEvtxParser(src)
	count=0
	with open(dst,"w",encoding="utf-8") as out:
		for record in parser.records_json():
			out.write(json.dumps(json.loads(record["data"]),ensure_ascii=False)+"\n")
			count+=1
	return count

if __name__ == "__main__":
	n=convert(sys.argv[1],sys.argv[2])
	print(f"Đã chuyển {n} sự kiện")
