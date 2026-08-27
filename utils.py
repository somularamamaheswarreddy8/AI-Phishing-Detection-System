import urllib.parse
import re

def get_uci_features(url):
    url = str(url).lower()
    # Ensure scheme for parsing
    if not re.match(r'^[a-zA-Z]+://', url):
        url = 'http://' + url
    
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ''
    path = parsed.path or ''
    
    # 1. having_IP_Address
    has_ip = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+', host) else -1
    
    # 2. URL_Length
    # UCI thresholds: <54 -> -1, 54-75 -> 0, >75 -> 1
    url_len = 1 if len(url) > 75 else (0 if len(url) >= 54 else -1)
    
    # 3. Shortining_Service
    short_svc = 1 if any(s in host for s in ['bit.ly','tinyurl','goo.gl','ow.ly','t.co','is.gd','buff.ly','rebrand.ly','cutt.ly','rb.gy']) else -1
    
    # 4. having_At_Symbol
    at_sym = 1 if '@' in url else -1
    
    # 5. double_slash_redirecting
    dbl_slsh = 1 if url.rfind('//') > 7 else -1
    
    # 6. Prefix_Suffix
    pref_suff = 1 if '-' in host else -1
    
    # 7. having_Sub_Domain
    dots = host.count('.')
    sub_dom = 1 if dots > 3 else (0 if dots > 2 else -1)
    
    # 8. SSLfinal_State
    ssl = 1 if url.startswith('https') else -1
    
    # 9. Domain_registration_length
    dom_reg = -1 if any(kw in host for kw in ['login','verify','update','secure']) else 1
    
    # 10. Favicon
    fav = 1
    
    # 11. Port
    port = -1 if parsed.port in [None, 80, 443] else 1
    
    # 12. HTTPS_token
    token = 1 if 'https' in host else -1
    
    # 13. Request_URL
    req_url = -1
    
    # 14. URL_of_Anchor
    anchor = 0
    
    # 15. Links_in_tags
    links = 0
    
    # 16. SFH
    sfh = -1
    
    # 17. Submitting_to_email
    email_submit = 1 if 'mail()' in url or 'mailto:' in url else -1
    
    # 18. Abnormal_URL
    abnorm = 1 if host not in url else -1
    
    # 19. Redirect
    redir = 1 if url.count('//') > 1 else -1
    
    # 20. on_mouseover
    mouse = -1
    
    # 21. RightClick
    rclick = -1
    
    # 22. popUpWidnow
    popup = -1
    
    # 23. Iframe
    iframe = -1
    
    # 24. age_of_domain
    age = 1
    
    # 25. DNSRecord
    dns = 1
    
    # 26. web_traffic
    # Top domains usually have traffic
    top_domains = {'google.com', 'facebook.com', 'youtube.com', 'microsoft.com', 'amazon.com', 'apple.com', 'netflix.com', 'linkedin.com', 'wikipedia.org', 'twitter.com'}
    traffic = 1 if any(d in host for d in top_domains) else 0
    
    # 27. Page_Rank
    rank = 1 if any(d in host for d in top_domains) else -1
    
    # 28. Google_Index
    goog = 1 if any(d in host for d in top_domains) else -1
    
    # 29. Links_pointing_to_page
    pt_links = 1 if any(d in host for d in top_domains) else 0
    
    # 30. Statistical_report
    stats = -1 if any(kw in host for kw in ['login','verify','secure','account']) else 1

    return [has_ip, url_len, short_svc, at_sym, dbl_slsh, pref_suff, sub_dom, ssl, dom_reg, fav, 
             port, token, req_url, anchor, links, sfh, email_submit, abnorm, redir, mouse, 
             rclick, popup, iframe, age, dns, traffic, rank, goog, pt_links, stats]
