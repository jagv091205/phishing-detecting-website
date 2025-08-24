import requests
import re
import csv
# def convertion(url,prediction):
#     name = []
    
#     # found_url = find_url_in_csv('Datafiles/phishurls.csv', url)
#     '''if "https://" in url:
#         urlz = url.replace("https://","")
#     if "http://" in url:
#         urlz = url.replace("http://","")
#     url_found = find_url_in_csv('Datafiles/legitimateurls.csv', urlz)'''
    
#     if(shortlink(url)==-1):
#         return [url,"Not Safe","Still want to Continue"]
#     elif(prediction==1):
#         return [url,"Safe","Continue","1"]
#     else:
#         return [url,"Not Safe","Still want to Continue"]


def convertion(url, prediction, feature_obj=None):
    reasons = []

    # Simple rule-based reasons
    if shortlink(url) == -1:
        reasons.append("This URL is using a suspicious shortening service (e.g., bit.ly).")

    if feature_obj:
        features = feature_obj.getFeaturesList()

        # Example mapping (index -> reason)
        feature_reasons = {
            0: "Website is using an IP address instead of domain name.",
            1: "URL length is unusually long.",
            2: "Suspicious shortening service detected.",
            3: "Symbol '@' found in URL (used to trick users).",
            4: "Multiple redirects found in the URL.",
            5: "Hyphen '-' used in domain name (often used in phishing).",
            6: "Too many subdomains in the URL.",
            7: "Website is not using HTTPS securely.",
            8: "Domain registration period is very short.",
            23: "Domain is very new (low age).",
            26: "Website has very low traffic (unpopular)."
        }

        # Go through features and add reasons
        for idx, val in enumerate(features):
            if val == -1 and idx in feature_reasons:
                reasons.append(feature_reasons[idx])

    if prediction == 1:
        return [url, "Safe", "Continue", "1", []]  # empty reason list for safe
    else:
        return [url, "Not Safe", "Still want to Continue", "0", reasons]

def shortlink(url):
    match = re.search(r'bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
                      r'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
                      r'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
                      r'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
                      r'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
                      r'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
                      r'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|tr\.im|link\.zip\.net',
                      url)
    if match:
        return -1
    return 1

def find_url_in_csv(csv_file, target_url):
    with open(csv_file, 'r', newline='', encoding='utf-8') as file:
        csv_reader = csv.reader(file)
        for row in csv_reader:
            url = row [0].strip() 
            if url == target_url:
                return url
    return None
