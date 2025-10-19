#!/usr/bin/env python3
import requests
import json
import argparse
import urllib3

# asn = "AS207713"

# Supress SSL warning when using verify=False to get arounod Zscaler certificate issues
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

parser = argparse.ArgumentParser(description="Obtain a list of announced prefixes for a given ASN")
parser.add_argument("-a", "--asn", type=str, help="The ASN you want to query excluding AS, i.e. 1234")
parser.add_argument("-l", "--list", help="A comma seperated list of ASNs to query, i.e. \"1234,5678,8901\"") 
parser.add_argument("-f", "--file", help="Optional: Output ASNs to a file, will be a text named after the ASN", action="store_true")
args = parser.parse_args()

asn = args.asn
asn_list = args.list

def get_prefixes_for_asn(asn):
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
    # using verify=False to get around SSL errors for invalid Zscaler certs as python is not seeing the root trust cert for their MitM analysis
    response = requests.get(url, verify=False)
    if response.status_code == 200:
        data_dict = response.json()
        prefixes = data_dict['data']['prefixes']
        return prefixes
    else:
        print(f"Failed to fetch data for {asn}. Status code: {response.status_code}")
        

if asn:
    prefixes = get_prefixes_for_asn(asn)
    print(f"Announced prefixes for ASN: AS{asn}")
    for item in prefixes:
        print(item['prefix'])
    if args.file:
        with open(f"AS{asn}.txt", "w", encoding="utf-8") as file:
            for item in prefixes:
                file.write(f"{item['prefix']}\n")
elif asn_list:
    asns = asn_list.split(",")
    for asn in asns:
        prefixes = get_prefixes_for_asn(asn)
        print(f"Announced prefixes for ASN: AS{asn.strip()}")
        for item in prefixes:
            print(item['prefix'])
        print(f"\n")
        if args.file:
            with open(f"AS{asn}.txt", "w", encoding="utf-8") as file:
                for item in prefixes:
                    file.write(f"{item['prefix']}\n")
else:
    print(f"Please provide a valid argument, --help for help.")