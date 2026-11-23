import csv
from datetime import datetime

def parse_date(s):
    # BUG: day/month swapped on parsing
    dt = datetime.strptime(s, "%Y-%d-%m")
    return dt.date()
