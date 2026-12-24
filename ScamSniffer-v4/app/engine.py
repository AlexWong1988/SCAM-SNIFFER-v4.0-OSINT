"""Offline analysis engine: indicator extraction, URL inspection, scam-type scoring.

No network access here. Every finding carries a plain-language reason so that a
volunteer can explain the result instead of quoting a number.
"""
import hashlib, ipaddress, re, unicodedata
from urllib.parse import unquote, urlsplit

# ── Reference data ────────────────────────────────────────────────────────────
OFFICIAL = {
    "dbs": ["dbs.com.sg", "dbs.com", "posb.com.sg"], "posb": ["posb.com.sg", "dbs.com.sg"],
    "ocbc": ["ocbc.com", "ocbc.com.sg"], "uob": ["uob.com.sg", "uobgroup.com", "uob.com"],
    "maybank": ["maybank2u.com.sg", "maybank.com", "maybank.com.sg"], "citibank": ["citibank.com.sg", "citi.com"],
    "hsbc": ["hsbc.com.sg", "hsbc.com"], "cimb": ["cimb.com.sg", "cimb.com"], "trustbank": ["trustbank.sg"],
    "singpass": ["singpass.gov.sg"], "cpf": ["cpf.gov.sg"], "iras": ["iras.gov.sg"], "scamshield": ["scamshield.gov.sg"],
    "singpost": ["singpost.com"], "speedpost": ["speedpost.com.sg", "singpost.com"], "ninjavan": ["ninjavan.co"],
    "singtel": ["singtel.com"], "starhub": ["starhub.com"], "simba": ["simba.sg"],
    "shopee": ["shopee.sg", "shopee.com"], "lazada": ["lazada.sg", "lazada.com"], "carousell": ["carousell.sg", "carousell.com"],
    "fairprice": ["fairprice.com.sg"], "ezlink": ["ezlink.com.sg"], "simplygo": ["simplygo.com.sg"], "grab": ["grab.com"],
    "paypal": ["paypal.com"], "microsoft": ["microsoft.com"], "apple": ["apple.com"], "google": ["google.com"],
    "whatsapp": ["whatsapp.com"], "telegram": ["telegram.org"], "facebook": ["facebook.com"], "instagram": ["instagram.com"],
    "netflix": ["netflix.com"], "amazon": ["amazon.sg", "amazon.com"], "dhl": ["dhl.com"], "fedex": ["fedex.com"],
    "binance": ["binance.com"], "coinbase": ["coinbase.com"], "metamask": ["metamask.io"], "ntuc": ["ntuc.org.sg", "ntuc.com.sg"],
}
# Names that are also ordinary words or short: only match as a whole label part.
SHORT = {"dbs", "uob", "cpf", "iras", "dhl", "grab", "simba", "apple", "ntuc", "cimb", "ocbc", "posb", "hsbc"}
OFFICIAL_SET = {d for v in OFFICIAL.values() for d in v} | {"gov.sg", "edu.sg", "youtube.com", "linkedin.com", "wikipedia.org",
    "straitstimes.com", "channelnewsasia.com", "mothership.sg"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "shorturl.at", "rb.gy", "rebrand.ly", "ow.ly", "t.ly",
              "s.id", "v.gd", "buff.ly", "shorturl.asia", "tiny.cc", "qrco.de", "goo.su", "lnkd.in"}
FREE_HOSTS = {"workers.dev", "pages.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "github.io", "gitbook.io",
              "framer.app", "weebly.com", "wixsite.com", "blogspot.com", "glitch.me", "herokuapp.com", "replit.app", "repl.co",
              "webflow.io", "square.site", "godaddysites.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org",
              "000webhostapp.com", "myshopify.com", "r2.dev", "surge.sh", "onrender.com", "azurewebsites.net", "sites.google.com"}
RISKY_TLDS = set("top xyz icu cyou cfd sbs click link live online site store shop vip club win bid loan work rest buzz quest monster "
                 "cam mom lol fun zip mov tk ml ga cf gq cc ru pw info asia sbs bond help beauty hair".split())
SECOND_LEVEL = {"com", "net", "org", "gov", "edu", "co", "ac", "per", "or", "ne", "go", "nom", "id", "ltd", "plc"}
FILE_EXT = set("pdf doc docx xls xlsx ppt pptx jpg jpeg png gif txt csv mp3 mp4 html htm php js css exe msi apk zip rar eml json xml".split())
BARE_TLDS = set("com net org sg my co io me cc app dev info biz tv ai gg uk us au cn hk id in ph th vn ru gov edu asia page tech world today "
                "finance money bank cash trade trading exchange pro life support services email group global company agency".split()) | RISKY_TLDS - FILE_EXT
HOMO = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s",
                      "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ո": "n"})
INVISIBLE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

TYPES = {
    "phishing": "Phishing", "goi": "Government official impersonation", "job": "Job scam", "investment": "Investment scam",
    "ecommerce": "E-commerce scam", "friend": "Fake friend call", "love": "Internet love scam", "loan": "Loan scam",
    "malware": "Malware / fake app", "tech": "Tech support scam", "service": "Insurance / subscription service impersonation",
    "social": "Social media takeover", "sextortion": "Sextortion / credit-for-sex", "bec": "Business email compromise",
    "prize": "Prize / lottery scam", "mule": "Money mule recruitment", "recovery": "Money recovery scam", "rental": "Rental scam",
}

# (weight, [types], title, why it matters, regex)
R = [
    (.55, ["phishing"], "Asks for an OTP, PIN, password or bank login", "Banks and agencies never ask for these by message or call.",
     r"\b(?:send|give|tell|share|provide|enter|key in|submit|confirm|verify|update|forward|reply with|need|read out|screenshot)\b[^.!?\n]{0,45}\b(?:otp|one[- ]time (?:password|pin|code)|pin (?:number|code)|password|cvv|card (?:number|details)|login details|(?:bank(?:ing)?|account|singpass) (?:login|credentials?|details)|verification code|6[- ]digit code)\b|(?:发|提供|输入|告诉).{0,8}(?:验证码|密码|银行卡)|(?:beri|hantar|masukkan|kongsi).{0,25}(?:otp|kata laluan|kod pengesahan)"),
    (.35, ["phishing"], "Claims an account is blocked, expiring or has unusual activity", "A common trick to make people click before thinking.",
     r"\b(?:account|card|access|singpass|wallet|simcard|sim card|number|digital token|membership|service|profile)\b[^.!?\n]{0,45}\b(?:suspend\w*|block\w*|lock\w*|restrict\w*|terminat\w*|deactivat\w*|expir\w*|disabl\w*|limited|on hold)\b|\b(?:unusual|suspicious|unauthori[sz]ed)\s+(?:\w+\s){0,2}(?:activity|login|sign[- ]?in|transaction|access|device|payment)|账户.{0,6}(?:冻结|异常|停用)|akaun.{0,20}(?:digantung|disekat|dibekukan)"),
    (.25, ["phishing"], "Pushes you to click a link to log in, verify or pay", "Open the official app or type the address yourself instead.",
     r"\b(?:click|tap|visit|follow|log ?in|verify|update|confirm|reschedule|pay|redeem|claim|activate|cancel)\b[^\n]{0,70}(?:https?://|www\.|\b(?:link|here)\b)|点击.{0,10}链接|klik.{0,15}(?:pautan|link|sini)"),
    (.35, ["phishing"], "Parcel, toll, fine or refund pretext", "Small 'fees' are used to capture card details.",
     r"\b(?:parcel|package|delivery|shipment|courier)\b[^\n]{0,80}\b(?:fee|failed|unable|unsuccessful|customs|held|incomplete|address|redeliver\w*|reschedul\w*)\b|\b(?:unpaid|outstanding|overdue|unsettled)\b[^.\n]{0,30}\b(?:fine|toll|erp|summons|bill|parking|tax)\b|\b(?:tax|gst|cdc|bill|payment)\b[^.\n]{0,25}\b(?:refund|rebate|voucher)s?\b[^\n]{0,50}\b(?:claim|link|click|expire\w*|credit\w*)\b|(?:包裹|快递).{0,15}(?:失败|费用|海关)"),
    (.6, ["goi"], "Impersonates police, courts, MAS or another authority", "Officials never ask you to transfer money, share bank logins or stay on a secret call.",
     r"\b(?:police|spf|mas|monetary authority|ica|immigration|moh|ministry of \w+|customs|interpol|court|attorney[- ]general|cad|commercial affairs|iras|cpf board|chinese (?:police|embassy)|inspector|officer)\b[^\n]{0,120}\b(?:money laundering|warrant|arrest\w*|investigat\w*|criminal|illegal|bail|safety account|safe account|case (?:number|no)|bank account|drug\w*|transfer|deported)\b|(?:公安|警察|法院|大使馆|移民局).{0,30}(?:洗钱|逮捕|案件|账户|调查)|(?:洗钱|逮捕令)|\bpolis\b.{0,60}(?:siasat|tangkap|waran|akaun)"),
    (.65, ["goi"], "Asks you to move money to a 'safe' or 'investigation' account", "No bank or agency runs 'safe accounts'. This is always a scam.",
     r"\b(?:safe(?:ty|keeping)?|secure|investigation|designated|government|escrow|holding|verification)\s+(?:bank )?accounts?\b|\btransfer\b[^.\n]{0,60}\b(?:for investigation|for verification|to assist (?:in|with))|安全账户|akaun selamat"),
    (.45, ["goi", "love", "investment"], "Tells you to keep it secret or stay on the line", "Isolation stops family, friends or bank staff from stepping in.",
     r"\b(?:do not|don'?t|dont|never)\s+(?:tell|inform|discuss|let)\b[^.!?\n]{0,45}\b(?:anyone|any ?body|family|bank|police|parents|wife|husband|children|friends|staff|others)\b|\bkeep (?:this|it) (?:a )?(?:secret|confidential|between us)|\bconfidential investigation\b|\bdo not hang up\b|\bstay on the (?:line|call)|不要告诉|保密|jangan beritahu"),
    (.45, ["job"], "Paid for simple online tasks", "Paid likes, reviews and 'order boosting' are the usual opening of a job scam.",
     r"\b(?:like|rate|review|subscribe|follow|boost\w*|optimi[sz]\w*|complete|data)\b[^.\n]{0,40}\b(?:videos?|products?|hotels?|listings?|merchants?|apps?|tasks?|orders?|missions?|channels?|posts?)\b[^\n]{0,80}(?:\$|\bsgd\b|\bearn\w*|\bpaid\b|\bcommission\w*|\bsalary\b|\bincome\b|\bper day\b|\bdaily\b)|(?:\$\s?\d+|\bearn\b|\bpaid\b)[^\n]{0,60}\b(?:like|liking|rate|rating|review(?:ing)?|follow(?:ing)?|subscrib\w*)\b[^.\n]{0,25}\b(?:videos?|products?|hotels?|channels?|posts?|apps?)\b|刷单|点赞赚|做任务.{0,8}佣金|tugasan mudah"),
    (.5, ["job"], "Unrealistic pay for easy, remote or part-time work", "Real employers do not hire strangers by chat with no interview.",
     r"\b(?:part[- ]?time|work from home|wfh|remote|online|flexible|freelance|easy|simple|side)\b[^\n]{0,60}\b(?:job|work|income|earn\w*|hiring|recruit\w*|vacanc\w*)\b[^\n]{0,120}(?:(?:s?\$|sgd|usd|rm)\s?\d{2,}|\d{2,}\s?(?:sgd|usd|/day|per day|a day|daily)|no experience|no interview)|\bearn\b[^.\n]{0,20}\$?\d{2,}[^.\n]{0,20}\b(?:daily|per day|a day|/day|per hour|weekly)\b|日赚|轻松赚钱|高薪兼职|kerja (?:sambilan|dari rumah).{0,60}(?:rm|\$|gaji)"),
    (.6, ["job", "investment", "loan", "prize", "recovery"], "Pay first to work, withdraw, borrow or collect", "Having to pay to receive money is the clearest scam sign there is.",
     r"\b(?:pay|top[- ]?up|deposit|transfer|recharge|prepay|advance|send)\b[^.\n]{0,70}\b(?:to (?:unlock|withdraw|release|continue|start|receive|proceed|complete|claim|activate|process|secure)|before (?:you can )?(?:withdraw\w*|start\w*|receiv\w*|disburs\w*|releas\w*))|\b(?:processing|admin(?:istrative)?|registration|activation|withdrawal|release|handling|training|insurance|legal|clearance|unlock\w*)\s+(?:fee|charge|deposit)s?\b[^.\n]{0,60}\b(?:pay|transfer|first|required|before|paynow|upfront)\b|\bpay\b[^.\n]{0,30}\b(?:processing|admin|registration|activation|withdrawal|release|handling|legal)\s+fee|充值.{0,10}(?:提现|解锁)|先付|保证金|bayar.{0,30}(?:dahulu|yuran)"),
    (.55, ["investment"], "Promises guaranteed, high or risk-free returns", "No licensed adviser can guarantee high returns. Check the MAS register.",
     r"\b(?:guarantee[d]?|risk[- ]?free|no risk|sure[- ]?win|confirm(?:ed)? profit|fixed)\b[^.\n]{0,40}\b(?:returns?|profits?|income|earnings?|gains?|roi|payouts?|win)\b|\b\d{2,4}\s?%\s*(?:\w+\s){0,2}(?:returns?|profits?|roi|gains?|daily|weekly|monthly|per (?:day|week|month))\b|\b(?:double|triple)\s+your\s+(?:money|investment|capital)|稳赚|保本|高回报|pulangan (?:tinggi|dijamin)"),
    (.35, ["investment"], "Trading group, insider tips or crypto platform", "Fake groups full of 'winners' and fake dashboards are used to build trust.",
     r"\b(?:trading|investment|crypto|forex|stock|signal|ipo)\b[^.\n]{0,40}\b(?:group|signals?|mentor|guru|platform|channel|tips?|class|community|expert)\b|\b(?:my|our) (?:uncle|mentor|teacher|professor|analyst)\b[^.\n]{0,60}\b(?:trad\w*|invest\w*|crypto|signal\w*)\b|\binsider (?:info\w*|tips?|news)|投资群|内幕消息|虚拟币"),
    (.4, ["investment", "job"], "Payment in cryptocurrency or gift cards", "These cannot be reversed or traced easily, which is why scammers want them.",
     r"\b(?:send|pay|buy|transfer|deposit|top[- ]?up|purchase|convert\w*)\b[^.\n]{0,45}\b(?:usdt|bitcoin|btc|eth(?:ereum)?|crypto\w*|gift ?cards?|itunes|google play cards?|steam cards?|razer gold|alipay credits?)\b|礼品卡|泰达币"),
    (.55, ["friend"], "'Guess who' or changed-number opening", "Call the friend on their old number before doing anything.",
     r"\b(?:guess who|can(?:'|no)?t (?:you )?recogni[sz]e my voice|don'?t you remember me|do you remember me|(?:this is|it'?s) my new (?:number|hp|phone)|(?:changed|lost|new) (?:my )?(?:number|phone|hp)\b[^.\n]{0,40}\b(?:save|number|delete|old))|猜猜我是谁|换(?:了)?(?:新)?号码|nombor baru saya"),
    (.4, ["friend", "love", "social"], "Emergency request to borrow or send money", "Verify by calling a number you already had. Voices and videos can be faked.",
     r"\b(?:lend|borrow|help me (?:pay|transfer|buy)|urgent(?:ly)? need|emergency|stuck (?:at|in|overseas))\b[^\n]{0,70}(?:\$\s?\d+|\b(?:money|cash|transfer|paynow|loan|funds?|contractor|hospital)\b)|借.{0,6}(?:钱|块)|急用钱|pinjam.{0,20}(?:duit|wang)"),
    (.4, ["love"], "Fast romance from someone you have not met", "Refusing video calls, being overseas and sudden needs are the usual pattern.",
     r"\b(?:my (?:love|dear|darling|queen|king)|honey|sweetheart|soulmate|i love you|fell in love|marry you)\b[^\n]{0,250}\b(?:money|customs|parcel|transfer|visa|ticket|hospital|surgery|invest\w*|gift|inheritance|oil rig|army|deployed)\b"),
    (.6, ["loan"], "Unsolicited loan offer", "Licensed moneylenders may not advertise by SMS, WhatsApp or calls.",
     r"\b(?:loan|cash advance|moneylend\w*|money lender|pinjaman)\b[^\n]{0,90}\b(?:approv\w*|instant|fast|low interest|no (?:credit )?check\w*|whatsapp|same day|interest rate|\d(?:\.\d+)?%|licensed|segera|blacklist\w*)\b|\b(?:fast|instant|easy|quick) (?:cash|loan)\b|贷款.{0,12}(?:秒批|低息|快速)"),
    (.65, ["malware"], "Asks you to install an app file or allow remote access", "APK files and remote-control apps can empty bank accounts.",
     r"\.apk\b|\b(?:install|download|open)\b[^.\n]{0,45}\b(?:anydesk|teamviewer|rustdesk|quicksupport|airdroid|ultraviewer|zoho assist|apk|our app|this app)\b|\b(?:disable|turn off|off)\b[^.\n]{0,25}\b(?:play protect|antivirus|security)\b|\b(?:share|sharing) (?:your )?screen\b|\bscreen[- ]?shar\w*|下载.{0,8}(?:apk|软件|应用)|muat turun.{0,20}(?:apk|aplikasi)"),
    (.45, ["tech"], "Fake virus, computer or refund support", "Real support never cold-calls or shows a phone number in a pop-up.",
     r"\b(?:computer|device|pc|laptop|windows|phone|ip address)\b[^.\n]{0,45}\b(?:virus\w*|infected|hacked|compromised|malware|trojan|blocked)\b|\b(?:call|contact) (?:microsoft|apple|windows|our) (?:support|technician|helpline)"),
    (.5, ["service"], "Claims a policy or subscription will auto-deduct unless cancelled", "Used to start calls posing as NTUC, UnionPay, WeChat or Tencent staff.",
     r"\b(?:insurance|policy|subscription|membership|protection plan|premium)\b[^\n]{0,90}\b(?:auto(?:matic\w*)?[- ]?(?:renew\w*|deduct\w*|debit\w*|charg\w*)|will be (?:deducted|charged|renewed|activated)|deduct\w*|cancel (?:it|now|the|your)|unsubscrib\w*|expir\w*)\b|(?:保险|会员|百万保障).{0,20}(?:扣费|到期|取消|自动)"),
    (.45, ["social"], "Asks for a code or a vote to help a contact", "This is how WhatsApp and Telegram accounts are stolen.",
     r"\b(?:vote for|help (?:me )?vote|online contest|voting)\b[^\n]{0,80}(?:http|link|code|number)|\b(?:sent|received?|got|forward|send)\b[^.\n]{0,45}\b(?:whatsapp|telegram|sms|registration|6[- ]?digit)\b[^.\n]{0,20}\bcode\b"),
    (.6, ["sextortion"], "Threat to release intimate images, or escort 'deposit'", "Do not pay. Paying leads to more demands. Keep the evidence and report.",
     r"\b(?:nude|naked|intimate|sex|private|webcam|explicit)\b[^\n]{0,45}\b(?:videos?|photos?|pictures?|pics|recording|footage)\b[^\n]{0,120}\b(?:send|pay|leak|expose|share|upload|post|contacts|family|release|transfer)\b|\b(?:escort|massage|special service|girl)\b[^\n]{0,60}\b(?:deposit|protection fee|security (?:fee|deposit)|syndicate)\b|裸照|裸聊"),
    (.55, ["bec"], "Changed bank details or urgent payment instruction", "Confirm by calling a number already on file, never one in the message.",
     r"\b(?:change[ds]?|new|updated?|revised|different)\b[^.\n]{0,25}\b(?:bank(?:ing)?|beneficiary|remittance|payment)\s+(?:account|details|information|instructions?)\b|\b(?:ceo|director|boss|managing director)\b[^\n]{0,60}\b(?:urgent|wire|gift cards?|transfer|payment)\b|\bi'?m in a meeting\b[^\n]{0,80}\b(?:urgent|favou?r|gift|task)\b"),
    (.5, ["prize"], "You have won, or are entitled to, something unexpected", "You cannot win a contest you did not enter.",
     r"\b(?:congratulations?|congrats|you(?:'ve| have)? (?:been )?(?:won|win|selected|chosen)|lucky (?:draw|winner|customer)|winner)\b[^\n]{0,80}\b(?:prize|cash|gift|reward|voucher|iphone|claim|lottery|\$\s?\d+)|恭喜.{0,12}(?:中奖|获得)|tahniah.{0,40}(?:menang|hadiah)"),
    (.6, ["mule"], "Wants to use your bank account, Singpass or SIM card", "Lending these is an offence in Singapore, even if you did not know why.",
     r"\b(?:rent|lend|borrow|use|sell|buy|need|loan)\b[^.\n]{0,25}\b(?:your|ur|personal)?\s?(?:bank accounts?|singpass|sim cards?|atm cards?|paynow account)\b[^.\n]{0,50}(?:\$|\b(?:paid|earn|commission|month\w*|cash|receive|transfer|weekly|daily)\b)|\breceive (?:money|funds|payments?)\b[^.\n]{0,50}\b(?:transfer|forward|withdraw|keep)\b|出租.{0,6}(?:账户|银行卡)|代收款"),
    (.6, ["recovery"], "Offers to recover money already lost to a scam", "Second-round scam aimed at victims. Police and banks do not charge fees.",
     r"\b(?:recover|retrieve|get back|refund)\b[^.\n]{0,45}\b(?:lost|scammed|stolen)\b[^.\n]{0,25}\b(?:money|funds|crypto|bitcoin|assets)?|\b(?:recovery|asset recovery) (?:agent|expert|team|service|specialist)\b"),
    (.4, ["rental"], "Deposit before viewing a property", "Verify the agent in the CEA public register and view first.",
     r"\b(?:rent(?:al)?|room|apartment|condo|hdb|unit|landlord|tenant|viewing)\b[^\n]{0,100}\b(?:deposit|reserve|booking fee|secure the unit)\b[^\n]{0,60}\b(?:before|first|overseas|to (?:view|secure|reserve)|paynow|transfer)\b"),
    (.35, ["ecommerce"], "Moves the deal off the platform, or insists on direct transfer", "You lose buyer protection when you pay outside the platform.",
     r"\b(?:paynow|bank transfer|paylah|transfer)\b[^\n]{0,50}\b(?:to (?:reserve|confirm|secure|chope)|first|only|before (?:delivery|shipping|collection))\b|\b(?:pay|deal|chat|continue)\b[^.\n]{0,20}\b(?:outside|off) (?:the )?(?:platform|app|carousell|shopee|lazada)|\b(?:concert|event) tickets?\b[^\n]{0,60}\b(?:transfer|paynow|cheap|deposit|last)\b|\b(?:pre-?order|factory price|clearance)\b[^\n]{0,60}\b(?:deposit|full payment|paynow|transfer)\b"),
    (.35, ["ecommerce", "phishing"], "Fake buyer sending a payment or courier link", "Sellers never need to enter card details to receive money.",
     r"\b(?:i(?:'ve| have)? (?:paid|made payment)|payment (?:has been )?(?:made|pending)|receive (?:the |your )?(?:payment|money|funds))\b[^\n]{0,80}\b(?:link|scan|qr|courier|http\S*|confirm)\b"),
    (.15, [], "Creates urgency or threatens consequences", "Pressure is designed to stop you from checking.",
     r"\b(?:urgent(?:ly)?|immediately|asap|act now|final (?:notice|warning|reminder)|last (?:chance|day|reminder)|within \d+\s*(?:min\w*|hours?|hrs?|days?)|expires? (?:today|soon|tonight|in)|limited (?:time|slots?)|hurry|or else|legal action)\b|马上|立即|尽快|segera"),
    (.12, [], "Moves the chat to WhatsApp, Telegram or WeChat", "Not proof by itself, but it avoids platform checks.",
     r"\b(?:add|contact|message|msg|text|pm|chat|join|reach|whatsapp|click)\b[^.\n]{0,40}(?:\bwhatsapp\b|\btelegram\b|\bwechat\b|\bline id\b|t\.me/|wa\.me/)|加(?:我)?(?:微信|WhatsApp)"),
    (.25, ["phishing"], "Asks for identity documents or NRIC", "Identity details are used to open accounts or take loans in your name.",
     r"\b(?:send|upload|provide|submit|share|need|give|photo of|picture of|update)\b[^.\n]{0,40}\b(?:nric|passport|identity card|\bic\b (?:number|front|photo|copy)|fin number)\b|身份证"),
]
RULES = [(w, t, a, b, re.compile(rx, re.I)) for w, t, a, b, rx in R]
NEGATED = re.compile(r"\b(?:never|will not|won'?t|do not|don'?t|dont|does not|should not|must not|cannot|beware(?: of)?|avoid|be wary|scammers?|not to)\b[^.!?\n]{0,60}$", re.I)
NEG_OK = {"Tells you to keep it secret or stay on the line"}  # the negation IS the signal here

LEVELS = [(70, "high", "High risk"), (35, "medium", "Suspicious"), (1, "low", "Some warning signs"), (0, "none", "No known signs found")]


def level(score):
    return next((k, label) for floor, k, label in LEVELS if score >= floor)


# ── Text handling ─────────────────────────────────────────────────────────────
def normalise(raw):
    t = unicodedata.normalize("NFKC", INVISIBLE.sub("", raw))
    t = re.sub(r"\[(?:\.|dot)\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[:\]", ":", t)
    t = re.sub(r"\bhxxp", "http", t, flags=re.I)
    return t.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')


def defang(s):
    return re.sub(r"(?<=[\w-])\.(?=[\w-])", "[.]", re.sub(r"http", "hxxp", s, flags=re.I))


def registrable(host):
    p = host.lower().rstrip(".").split(".")
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in SECOND_LEVEL else 2
    return ".".join(p[-n:])


def is_official(host):
    p = host.lower().rstrip(".").split(".")
    return any(".".join(p[i:]) in OFFICIAL_SET for i in range(len(p)))


def under(host, domain):
    return host == domain or host.endswith("." + domain)


def clean_host(host):
    host = host.lower().strip().rstrip(".")
    try:
        return host.encode("idna").decode() if not host.isascii() else host
    except UnicodeError:
        raise ValueError("bad host")


def find_urls(text):
    out, seen = [], set()
    pat = r"https?://[^\s<>\"'，。；）】]+|(?<![@\w.-])(?:[\w-]{1,63}\.){1,10}[^\W\d_]{2,24}(?::\d+)?(?:/[^\s<>\"'，。；）】]*)?"
    for m in re.finditer(pat, text, re.I):
        u = m.group(0).rstrip(".,;:!?)]}*_")
        full = u if re.match(r"https?://", u, re.I) else "http://" + u
        try:
            s = urlsplit(full)
            host = clean_host(s.hostname or "")
            _ = s.port
        except ValueError:
            continue
        if not host or ("." not in host):
            continue
        if not re.match(r"https?://", u, re.I):
            tld = host.rsplit(".", 1)[-1]
            if tld not in BARE_TLDS and not tld.startswith("xn--"):
                continue
            if "/" not in u and not re.search(r"[a-z]", host.rsplit(".", 1)[0]):
                continue
            # "meeting.Now" is a missing space, not a web address
            if "/" not in u and re.search(r"[a-z]\.[A-Z][a-z]+$", u):
                continue
        if full.lower() not in seen:
            seen.add(full.lower())
            out.append({"url": full, "host": host, "had_scheme": full == u})
    return out[:40]


def edit1(a, b):
    """True when a and b differ by one edit or one swapped pair."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def inspect_url(url, had_scheme=True):
    """Pattern checks on an address. Does not contact the site."""
    f = []
    def add(w, title, why):
        f.append({"weight": w, "title": title, "why": why})
    s = urlsplit(url)
    host = clean_host(s.hostname or "")
    base = registrable(host)
    shown = host
    try:
        shown = host.encode().decode("idna") if "xn--" in host else host
    except UnicodeError:
        pass
    res = {"url": url, "host": host, "domain": base, "official": is_official(host), "findings": f}
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        add(.5, "Uses a raw IP address instead of a name", "Genuine companies use their own domain name.")
        res["domain"] = str(ip)
        base = None
    except ValueError:
        pass
    if s.username is not None:
        add(.6, "Hides the real site after an @ sign", f"The real destination is {host}.")
    if res["official"]:
        return res
    if base:
        if base in SHORTENERS or host in SHORTENERS:
            add(.25, "Shortened link hides the destination", "Expand it with an online check before trusting it.")
        free = next((d for d in FREE_HOSTS if under(host, d)), None)
        if free:
            add(.3, f"Hosted on a free service ({free})", "Anyone can create a page there in minutes. Banks and agencies do not use it.")
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            add(.2, f"Uses .{tld}, a domain ending often seen in scams", "Not proof by itself.")
        if "xn--" in host:
            add(.35, "Uses non-English lookalike characters", f"Displays as {shown}.")
        if re.search(r"(?:^|[.-])gov[.-]sg(?:[.-]|$)", host):
            add(.8, "Pretends to be a .gov.sg site", f"Real government sites END with .gov.sg. This one belongs to {base}.")
        plain = re.sub(r"[\u0300-\u036f]", "", unicodedata.normalize("NFKD", shown)).translate(HOMO)
        parts = [p for p in re.split(r"[.-]", plain) if p]
        raw_parts = [p for p in re.split(r"[.-]", shown) if p]
        for brand, official in OFFICIAL.items():
            exact = brand in raw_parts or (brand not in SHORT and any(brand in p for p in raw_parts))
            squashed = brand in parts or (brand not in SHORT and any(brand in p for p in parts))
            near = len(brand) >= 5 and any(edit1(brand, p) for p in raw_parts if len(p) >= 5)
            glued = brand in SHORT and any(re.fullmatch(rf"(?:my|e|i|sg|the)?{brand}(?:bank|sg|online|secure|login|verify|pay|digibank|group|card|help|alert)+\d*", p) for p in parts)
            if exact or squashed or near or glued:
                kind = "Uses" if exact else "Imitates"
                add(.6, f"{kind} the name '{brand}' but is not its website", f"The official site is {official[0]}.")
                break
        if len(host.split(".")) >= 5:
            add(.15, "Unusually long chain of subdomains", "Used to push the real domain out of view on phones.")
        if re.search(r"(?:login|verify|secure|update|account|confirm|unlock|refund|claim|bonus|reward|otp|token|wallet)", host):
            add(.2, "Account or reward words in the site name", "Common in throw-away phishing sites.")
        if host.replace("xn--", "").count("-") >= 3:
            add(.12, "Many hyphens in the site name", "Common in generated scam domains.")
    path = unquote(s.path).lower()
    if re.search(r"\.(?:apk|exe|msi|scr|bat|cmd|ps1|vbs|js|jar|dmg|ipa)$", path):
        add(.65, "Downloads a program or app file", "Do not open it. Install apps only from the official stores.")
    if s.scheme == "http" and had_scheme:
        add(.1, "Connection is not encrypted (http)", "Do not enter any details there.")
    try:
        if s.port not in (None, 80, 443):
            add(.15, f"Unusual port {s.port}", "Public services rarely use one.")
    except ValueError:
        pass
    return res


# ── Phones ────────────────────────────────────────────────────────────────────
CC = {"1": "USA / Canada", "7": "Russia / Kazakhstan", "20": "Egypt", "27": "South Africa", "33": "France", "34": "Spain", "39": "Italy",
      "44": "United Kingdom", "49": "Germany", "60": "Malaysia", "61": "Australia", "62": "Indonesia", "63": "Philippines", "64": "New Zealand",
      "65": "Singapore", "66": "Thailand", "81": "Japan", "82": "South Korea", "84": "Vietnam", "86": "China", "91": "India", "92": "Pakistan",
      "94": "Sri Lanka", "95": "Myanmar", "212": "Morocco", "233": "Ghana", "234": "Nigeria", "254": "Kenya", "852": "Hong Kong", "853": "Macau",
      "855": "Cambodia", "856": "Laos", "880": "Bangladesh", "886": "Taiwan", "971": "United Arab Emirates", "972": "Israel", "977": "Nepal"}
KNOWN_NUMBERS = {"1799": "ScamShield Helpline (official)", "999": "Police emergency (official)", "995": "Ambulance and fire (official)",
                 "18002550000": "Police Hotline (official)", "18003396963": "DBS/POSB fraud hotline (official)", "63396963": "DBS/POSB fraud hotline (official)",
                 "63633333": "OCBC hotline (official)", "62550160": "UOB fraud hotline (official)", "63375519": "Citibank fraud hotline (official)",
                 "63337777": "CIMB hotline (official)", "18004722669": "HSBC hotline (official)", "64722669": "HSBC hotline (official)",
                 "18006292265": "Maybank hotline (official)", "65335229": "Maybank hotline (official)", "67477000": "Standard Chartered hotline (official)"}


def inspect_phone(raw):
    s = re.sub(r"[^\d+]", "", str(raw))
    plus = s.startswith("+") or s.startswith("00")
    d = re.sub(r"^(?:\+|00)", "", s)
    if not 3 <= len(d) <= 15:
        raise ValueError("That does not look like a phone number.")
    notes, w = [], 0
    local = d[2:] if d.startswith("65") and len(d) == 10 else d
    norm, country, kind = "+" + d if plus else d, None, "Unknown format"
    if local in KNOWN_NUMBERS:
        notes.append("Matches an official number. Caller ID can be faked, so an incoming call showing it proves nothing: hang up and dial it yourself.")
        return {"number": local, "country": "Singapore", "kind": KNOWN_NUMBERS[local], "notes": notes, "weight": 0, "official": True}
    if len(local) == 8 and local[0] in "3689" and (local is not d or not plus or d.startswith("65")):
        country, norm = "Singapore", "+65" + local
        kind = {"3": "Internet (VoIP) number", "6": "Landline", "8": "Mobile", "9": "Mobile"}[local[0]]
        if local[0] == "3":
            w = .2
            notes.append("Internet numbers are cheap to rent in bulk and can be operated from anywhere.")
        notes.append("Local calls show no '+'. If an incoming call showed '+65…', it came from overseas and may be spoofed.")
    elif re.fullmatch(r"1[89]00\d{7}", d):
        country, kind = "Singapore", "Toll-free / premium hotline"
        notes.append("Hotlines receive calls. They do not normally call or message you.")
    else:
        c = next((d[:n] for n in (3, 2, 1) if d[:n] in CC), None)
        if c and (plus or len(d) > 9):
            country, kind, norm = CC[c], "Overseas number", "+" + d
            if c == "65":
                w = .4
                notes.append("Starts with 65 but has the wrong number of digits. Not a valid Singapore number.")
            else:
                w = .2
                notes.append("Unexpected overseas calls claiming to be a Singapore bank or agency are scams.")
        else:
            notes.append("Not a normal Singapore number, and no known country code.")
    return {"number": norm, "country": country, "kind": kind, "notes": notes, "weight": w, "official": False}


# ── Crypto wallets (real checksum validation) ─────────────────────────────────
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(s):
    n = 0
    for c in s:
        i = B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    try:
        raw = n.to_bytes(25, "big")
    except OverflowError:
        return None
    return raw[:21] if hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:] else None


def _bech32(s):
    s = s.lower()
    if not s.startswith("bc1"):
        return False
    cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = [cs.find(c) for c in s[3:]]
    if min(data) < 0:
        return False
    chk = 1
    for v in [3, 3, 0, 2, 3] + data:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk in (1, 0x2bc830a3)


def inspect_wallet(a):
    a = a.strip()
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", a):
        return {"address": a, "network": "Ethereum / EVM (ETH, USDT-ERC20, BNB…)", "valid": True, "explorer": f"https://etherscan.io/address/{a}",
                "note": "Format is valid. The same address can be used on several networks, so check each one."}
    if re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", a):
        ok = (_b58check(a) or b"\0")[0] == 0x41
        return {"address": a, "network": "TRON (USDT-TRC20)", "valid": ok, "explorer": f"https://tronscan.org/#/address/{a}",
                "note": "USDT on TRON is widely used by scam syndicates because fees are low." if ok else "Checksum failed: mistyped or invented address."}
    if re.fullmatch(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}", a):
        ok = (_b58check(a) or b"\xff")[0] in (0, 5)
        return {"address": a, "network": "Bitcoin", "valid": ok, "explorer": f"https://mempool.space/address/{a}",
                "note": "Checksum is valid." if ok else "Checksum failed: mistyped or invented address."}
    if re.fullmatch(r"bc1[02-9ac-hj-np-z]{11,71}", a.lower()):
        ok = _bech32(a)
        return {"address": a, "network": "Bitcoin (SegWit)", "valid": ok, "explorer": f"https://mempool.space/address/{a}",
                "note": "Checksum is valid." if ok else "Checksum failed: mistyped or invented address."}
    return {"address": a, "network": None, "valid": False, "explorer": None, "note": "Not a Bitcoin, Ethereum or TRON address."}


# ── Personal data ─────────────────────────────────────────────────────────────
def nric_ok(s):
    s = s.upper()
    if not re.fullmatch(r"[STFGM]\d{7}[A-Z]", s):
        return False
    t = sum(int(d) * w for d, w in zip(s[1:8], (2, 7, 6, 5, 4, 3, 2))) + {"T": 4, "G": 4, "M": 3}.get(s[0], 0)
    if s[0] == "M":
        return "KLJNPQRTUWX"[10 - t % 11] == s[8]
    return ("JZIHGFEDCBA" if s[0] in "ST" else "XWUTRQPNMLK")[t % 11] == s[8]


def luhn(d):
    t = 0
    for i, c in enumerate(reversed(d)):
        n = int(c) * (2 if i % 2 else 1)
        t += n - 9 if n > 9 else n
    return t % 10 == 0


def redact(text):
    """Mask personal data. Returns (masked text, counts)."""
    n = {}
    def mask(kind, label):
        def go(m):
            n[kind] = n.get(kind, 0) + 1
            return label
        return go
    def nric(m):
        s = m.group(0)
        n["NRIC/FIN"] = n.get("NRIC/FIN", 0) + 1
        return s[0] + "XXXX" + s[5:]  # PDPC-style partial NRIC
    text = re.sub(r"\b[STFGMstfgm]\d{7}[A-Za-z]\b", nric, text)
    def card(m):
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 19 and d[0] in "3456" and luhn(d):
            n["Card number"] = n.get("Card number", 0) + 1
            return "[card …" + d[-4:] + "]"
        return m.group(0)
    text = re.sub(r"\b\d(?:[ -]?\d){12,18}\b", card, text)
    text = re.sub(r"(?i)\b((?:otp|pin|password|passcode|cvv|verification code)\b(?:\s+(?:is|code|number))*\s*[:=]?\s*)(?=\S*\d)[^\s,.;]{3,}", lambda m: (n.__setitem__("OTP/password", n.get("OTP/password", 0) + 1), m.group(1) + "[removed]")[1], text)
    text = re.sub(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}", mask("Email", "[email]"), text)
    text = re.sub(r"(?<![\w.])(?:\+?65[ -]?)?[3689]\d{3}[ -]?\d{4}(?![\w])", mask("Phone", "[phone]"), text)
    text = re.sub(r"(?i)\b(?:blk|block)\s+\d+\w?[^\n,]{0,40}|#\d{2}-\d{2,4}\b|\bsingapore\s+\d{6}\b", mask("Address", "[address]"), text)
    return text, n


# ── Extraction + scoring ──────────────────────────────────────────────────────
ACCT = re.compile(r"(?i)\b(dbs|posb|ocbc|uob|maybank|citibank|cimb|hsbc|standard chartered|scb|trust|gxs|maribank|acc(?:oun)?t(?:\s*(?:no|number|num))?|a/c|bank)\b[^\d\n]{0,25}(\d(?:[ -]?\d){7,13})\b")


def extract(text):
    ind = {}
    def add(kind, value):
        ind.setdefault(kind, [])
        if value not in ind[kind] and len(ind[kind]) < 50:
            ind[kind].append(value)
    urls = find_urls(text)
    for u in urls:
        s = urlsplit(u["url"])
        if u["host"] in ("t.me", "telegram.me") and len(s.path) > 1:
            add("telegram", "@" + s.path.strip("/").removeprefix("s/").split("/")[0].lower())
        elif u["host"] in ("wa.me", "api.whatsapp.com"):
            m = re.search(r"\d{8,15}", s.path + s.query)
            if m:
                add("phone", "+" + m.group(0))
        elif not is_official(u["host"]):
            try:
                ipaddress.ip_address(u["host"])
                add("ip", u["host"])
            except ValueError:
                add("domain", u["host"])
    for e in re.findall(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}", text):
        add("email", e.lower().rstrip("."))
    rest = re.sub(r"https?://\S+", " ", text)
    for w in re.findall(r"\b(?:0x[0-9a-fA-F]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|bc1[02-9ac-hj-np-z]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b", rest):
        if inspect_wallet(w)["valid"]:
            add("wallet", w)
    accounts = set()
    for m in ACCT.finditer(rest):
        d = re.sub(r"\D", "", m.group(2))
        if 9 <= len(d) <= 14 and not (len(d) == 10 and d.startswith("65")) and not re.match(r"1[89]00\d{7}$", d):
            accounts.add(d)
            add("bank", d)
    for m in re.finditer(r"(?<![\w.$/-])(?:\+\d{1,3}[ -]?)?\(?\d(?:[ -]?\d){7,12}(?![\w%])", rest):
        d = re.sub(r"\D", "", m.group(0))
        if d in accounts or luhn(d) and len(d) >= 13:
            continue
        plus = m.group(0).startswith("+")
        if (plus and 9 <= len(d) <= 14) or (len(d) == 8 and d[0] in "3689") or (len(d) == 10 and d.startswith("65") and d[2] in "3689"):
            p = inspect_phone(m.group(0))
            if not p["official"]:
                add("phone", p["number"])
    for h in re.findall(r"(?i)(?:telegram|tele|tg)\s*(?:id|handle|username)?\s*[:：]?\s*(@[a-z]\w{4,31})", rest):
        add("telegram", h.lower())
    for u in re.findall(r"\b(?:\d{8,9}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])\b", rest):
        add("uen", u)
    return ind, urls


def assess(raw, registry_lookup=None, sender=""):
    """Main entry point. registry_lookup(kind, value) -> registry record or None."""
    text = normalise(raw)
    findings, scores, quoted = [], {}, []
    def add(w, types, title, why, evidence="", source="message"):
        findings.append({"weight": round(w, 2), "types": types, "title": title, "why": why, "evidence": evidence[:220], "source": source})
        for t in types:
            scores[t] = 1 - (1 - scores.get(t, 0)) * (1 - w)
    if INVISIBLE.search(raw.replace("\ufeff", "", 1)):
        add(.2, ["phishing"], "Contains hidden characters", "Used to slip past spam filters. Some apps add them innocently.")
    if re.search(r"[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]", text):
        add(.4, ["phishing"], "Mixes lookalike letters from another alphabet", "Used to fake trusted names and slip past filters.")
    for w, types, title, why, rx in RULES:
        for m in rx.finditer(text):
            if title not in NEG_OK and NEGATED.search(text[max(0, m.start() - 70):m.start()]):
                quoted.append(m.group(0)[:120])
                continue
            add(w, types, title, why, m.group(0).strip())
            break
    ind, urls = extract(text)
    links = []
    for u in urls:
        r = inspect_url(u["url"], u["had_scheme"])
        links.append(r)
        for x in r["findings"]:
            add(x["weight"], ["malware"] if "program or app" in x["title"] else ["phishing"] if x["weight"] >= .3 else [], x["title"], x["why"], defang(r["host"]), "link")
    for p in ind.get("phone", []):
        x = inspect_phone(p)
        if x["weight"]:
            add(x["weight"] * .6, [], f"{x['kind']}: {x['country'] or 'unknown origin'}", x["notes"][0], p, "phone")
    matches = []
    if registry_lookup:
        for kind, values in ind.items():
            for v in values:
                hit = registry_lookup(kind, v)
                if hit:
                    matches.append({"kind": kind, "value": v, "id": hit["id"], "status": hit["status"], "label": hit.get("label", "")})
                    if hit["status"] == "confirmed":
                        add(.9, [hit["type"]] if hit.get("type") in TYPES else [], "Matches a CONFIRMED scam entry in your registry", hit.get("label") or "Recorded earlier by your team.", v, "registry")
                    elif hit["status"] == "suspected":
                        add(.45, [], "Matches a suspected entry in your registry", hit.get("label") or "Recorded earlier by your team.", v, "registry")
    return finish({"findings": findings, "indicators": ind, "links": links, "matches": matches, "quoted": quoted[:5],
                   "personal": redact(text)[1], "sender": sender, "chars": len(raw)}, scores)


def finish(res, scores=None):
    """(Re)compute score, level and scam type from the findings."""
    if scores is None:
        scores = {}
        for f in res["findings"]:
            for t in f["types"]:
                scores[t] = 1 - (1 - scores.get(t, 0)) * (1 - f["weight"])
    left = 1.0
    seen = set()
    for f in sorted(res["findings"], key=lambda f: -f["weight"]):
        if f["title"] not in seen:  # the same sign on five links counts once
            seen.add(f["title"])
            left *= 1 - f["weight"]
    res["score"] = round((1 - left) * 100)
    res["level"], res["label"] = level(res["score"])
    ranked = sorted(((t, round(s * 100)) for t, s in scores.items() if s >= .25), key=lambda x: -x[1])
    res["types"] = [{"key": t, "name": TYPES[t], "score": s} for t, s in ranked[:3] if s >= .6 * ranked[0][1]]
    res["findings"].sort(key=lambda f: -f["weight"])
    return res
