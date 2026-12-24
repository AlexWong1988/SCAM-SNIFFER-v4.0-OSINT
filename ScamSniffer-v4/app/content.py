"""Guidance shown to volunteers. Phone numbers were checked on 24 Dec 2026 against
https://www.scamshield.gov.sg/bank-s-anti-scam-hotline/ - re-check them now and then."""

CHECKED = "24 Dec 2026"

# Public default. Trained volunteers are given their own reporting channel: set that link in Settings.
FORM = {"name": "Cyber Guardian Plus Reporting Form", "url": "https://form.gov.sg/6a0bd8bd90a168375f20ec88"}
# The first question of that form, in its own words
NATURES = ["Scam content", "Illegal Gambling Content", "Vice Content", "Child Sexual Abuse Material", "Drug-Related Information", "Providing information on other criminal activity"]

# Based on the Cyber Citizens on Patrol FAQ (ncpc.org.sg and police.gov.sg), read on 24 Dec 2026.
RULES = ["Observe only. Never message, call, join, buy from or test a suspected scammer.",
         "Use only what is publicly visible. Do not log in to suspicious sites or enter any details, even false ones.",
         "Record it straight away: screenshot, web address, account name, date and time. Scammers delete quickly.",
         "Report through the official channel. Do not post accusations or names in public.",
         "It is an offence to give the police false information on purpose. Write what you saw, not what you guess.",
         "Never capture, save or share child sexual abuse material. Note only the address, and ask your SPF contact how to report it.",
         "Danger to someone right now? Call 999. This app and the reporting form are not for emergencies."]
PLATFORM_HELP = {
    "Facebook": "Open the post or page > … > Report > Scam, fraud or false information.", "Instagram": "Open the post or profile > … > Report > Scam, fraud or spam.",
    "Telegram": "Open the channel > ⋮ > Report. Impersonation can also be reported to the @notoscam account.", "WhatsApp": "Open the contact or group info > Report.",
    "TikTok": "Hold the video, or open the profile > Share > Report > Frauds and scams.", "X": "Open the post > … > Report post.", "YouTube": "Under the video > … > Report > Spam or misleading.",
    "Carousell": "Open the listing > ⋮ > Report listing.", "Online advertisement": "Use the … or ⓘ on the ad > Report ad.", "LinkedIn / job site": "Open the post or job > … > Report.",
    "SMS": "Report it in the ScamShield app.", "Phone call": "Report it in the ScamShield app.", "App store": "Play Store: app page > ⋮ > Flag as inappropriate. App Store: Report a Problem."}

HOTLINES = [
    {"name": "ScamShield Helpline", "number": "1799", "note": "24/7. Unsure if it is a scam", "group": "main"},
    {"name": "Police emergency", "number": "999", "note": "Only for urgent police help", "group": "main"},
    {"name": "Police Hotline", "number": "1800 255 0000", "note": "Give information on scams", "group": "main"},
    {"name": "DBS / POSB", "number": "1800 339 6963", "note": "Overseas: +65 6339 6963", "group": "bank"},
    {"name": "OCBC", "number": "6363 3333", "note": "Press 8 to report fraud or freeze accounts", "group": "bank"},
    {"name": "UOB", "number": "6255 0160", "note": "", "group": "bank"},
    {"name": "Citibank", "number": "6337 5519", "note": "", "group": "bank"},
    {"name": "CIMB", "number": "6333 7777", "note": "", "group": "bank"},
    {"name": "HSBC", "number": "1800 472 2669", "note": "Overseas: +65 6472 2669", "group": "bank"},
    {"name": "Maybank", "number": "1800 629 2265", "note": "Overseas: +65 6533 5229", "group": "bank"},
    {"name": "Standard Chartered", "number": "6747 7000", "note": "", "group": "bank"},
    {"name": "Singpass Helpdesk", "number": "6335 3533", "note": "Check singpass.gov.sg for current hours", "group": "other"},
]
LINKS = [
    {"name": "ScamShield: I've been scammed", "url": "https://www.scamshield.gov.sg/i-ve-been-scammed/"},
    {"name": "Bank anti-scam hotlines (official list)", "url": "https://www.scamshield.gov.sg/bank-s-anti-scam-hotline/"},
    {"name": "Police e-Services (file a report)", "url": "https://www.police.gov.sg/e-services"},
    {"name": "MAS Financial Institutions Directory", "url": "https://eservices.mas.gov.sg/fid"},
    {"name": "MAS Investor Alert List", "url": "https://www.mas.gov.sg/investor-alert-list"},
    {"name": "CEA register of property agents", "url": "https://www.cea.gov.sg"},
]

FIRST = ["Stay calm and kind. Do not blame the person. Scammers are professionals.",
         "Stop all contact with the scammer. Do not send more money, even to 'unlock' a refund.",
         "Keep evidence: screenshots, numbers, links, account names and transfer receipts. Do not delete the chat."]
PLAYBOOKS = [
    {"key": "money", "name": "Sent money", "steps": ["Call the bank's fraud hotline NOW and ask to stop or trace the transfer. Minutes matter.",
        "Ask the bank to freeze affected accounts or use the kill switch.", "File a police report online or at a Neighbourhood Police Centre. The bank may ask for the report number.",
        "Note the time, amount, receiving bank and account number of every transfer.", "Watch for 'recovery agents' offering to get the money back. That is a second scam."]},
    {"key": "bank", "name": "Gave bank login, OTP or card details", "steps": ["Call the bank's fraud hotline and freeze access, cards and digital tokens.",
        "Check for new payees, changed limits and unknown transfers.", "Change the banking password from a different, clean device.", "File a police report if any money moved."]},
    {"key": "singpass", "name": "Gave Singpass details or approved a login", "steps": ["Reset the Singpass password in the official app or at singpass.gov.sg.",
        "If locked out, call the Singpass Helpdesk to suspend the account.", "Review Singpass transaction history for new bank accounts, phone lines or CPF activity.", "Tell the bank, and file a police report."]},
    {"key": "app", "name": "Installed an app or shared the screen", "steps": ["Turn on flight mode and switch off Wi-Fi straight away. Do not open the bank app.",
        "Use ANOTHER phone to call the bank and freeze accounts.", "Do not type any password on the affected phone.", "Back up photos only, then have the phone factory reset.", "Change passwords from a clean device and file a police report."]},
    {"key": "id", "name": "Shared NRIC, passport or selfie", "steps": ["Report it to the police if the details are being misused, and keep the report number.",
        "Check for unknown phone lines, loans or accounts in the coming weeks.", "Consider a credit bureau report to look for loans that are not theirs.", "Turn on alerts for bank transactions."]},
    {"key": "account", "name": "Lost WhatsApp, Telegram or social account", "steps": ["Log in again with their own number to push the scammer out, then log out all linked devices.",
        "Turn on two-step verification.", "Warn contacts by phone call or another app that messages may be fake.", "Report the takeover to the platform."]},
    {"key": "images", "name": "Threatened with intimate images", "steps": ["Do not pay. Paying usually brings more demands.", "Stop replying, but keep the messages and account names.",
        "File a police report. If there is any risk of self-harm, stay with the person and call 999, or SOS on 1767.", "Report the account to the platform and tighten privacy settings.", "If the person is under 18, involve a trusted adult and the police immediately."]},
    {"key": "mule", "name": "Lent or sold a bank account, Singpass or SIM", "steps": ["Stop at once. Do not move or withdraw any money that arrived.", "Contact the bank to report the account.",
        "Go to the police and explain what happened. Lending accounts can be an offence.", "Do not advise the person to delete anything."]},
]

TIPS = {
    "phishing": ("Fake messages or sites collect passwords, OTPs or card details.", ["Never open links in the message", "Type the address or use the official app", "Government sites end in .gov.sg"]),
    "goi": ("Callers pose as police, MAS, ICA or a bank and claim you are in trouble.", ["Hang up. Call 1799 or the agency yourself", "Officials never ask for transfers or bank logins by phone", "Never hand cash or valuables to an 'officer'"]),
    "job": ("Easy online tasks pay small amounts at first, then ask for bigger 'top-ups'.", ["Never pay to work or withdraw", "Check the company through its own website", "Leave the chat group. The 'winners' are fake"]),
    "investment": ("Chat groups and fake platforms promise high returns.", ["Check the firm in the MAS directory and Investor Alert List", "Guaranteed high returns do not exist", "Being able to withdraw once proves nothing"]),
    "ecommerce": ("Goods, tickets or rentals that never arrive after payment.", ["Pay only inside the platform", "Be careful with prices that are too good", "Buyers never need your card details to pay you"]),
    "friend": ("A 'friend' with a new number soon needs a loan.", ["Call the old number", "Ask something only the friend would know", "Do not transfer until you have spoken"]),
    "love": ("An online partner you have never met starts to need money.", ["Never send money to someone you have not met", "Do a reverse image search of the photos", "Talk to family or a friend about it"]),
    "loan": ("Loans offered by SMS or WhatsApp, with fees before payout.", ["Licensed moneylenders may not advertise by message", "Check the Ministry of Law's list of licensed moneylenders", "Never pay a fee to receive a loan"]),
    "malware": ("An app file or remote-control tool gives scammers the phone.", ["Install only from Play Store or App Store", "Never share your screen with a caller", "If installed: flight mode, then call the bank from another phone"]),
    "tech": ("Pop-ups or calls claim the computer is infected.", ["Close the browser or restart", "Never call the number in a pop-up", "Never allow remote access"]),
    "service": ("Callers pose as NTUC, UnionPay or WeChat about a policy you never bought.", ["Hang up and check with the company yourself", "You never need to pay to cancel something you did not buy", "Do not share your screen"]),
    "social": ("A contact asks for a code or a vote. Their account is already stolen.", ["Never share a 6-digit code", "Turn on two-step verification", "Check linked devices"]),
    "sextortion": ("Threats to share images, or 'deposits' for escorts.", ["Do not pay", "Keep evidence and report", "You are not alone. Speak to someone you trust"]),
    "bec": ("E-mails change a supplier's bank details or pose as the boss.", ["Confirm by calling a known number", "Use two-person approval", "Check the full sender address"]),
    "prize": ("You 'won' something and must pay or give details to collect.", ["You cannot win what you did not enter", "Never pay to claim a prize"]),
    "mule": ("Quick cash for use of your account, Singpass or SIM.", ["Never lend or sell accounts", "It is an offence that can lead to jail"]),
    "recovery": ("'Agents' promise to recover money lost to a scam.", ["Police and banks never charge to help", "Do not pay again"]),
    "rental": ("Fake agents ask for a deposit before viewing.", ["View first, pay later", "Check the agent on the CEA register"]),
}

REPLIES = {
    "en": {"name": "English",
           "high": "Hi, thank you for checking first. This shows strong signs of a SCAM ({type}).\n\nPlease do NOT click any link, reply, pay or share any code.\nBlock and report the sender.\n\nIf you already paid or shared bank details, call your bank's fraud hotline now, then file a police report. You can also call the ScamShield Helpline at 1799 (24/7).",
           "medium": "Hi, thank you for checking first. This looks SUSPICIOUS ({type}).\n\nPlease do not click, reply or pay until you have checked with the organisation yourself, using the number on its official website or app.\n\nIf unsure, call the ScamShield Helpline at 1799 (24/7).",
           "low": "Hi, thank you for checking. I did not find clear signs of a known scam, but that does NOT mean it is safe.\n\nDo not share OTPs or passwords, and check with the organisation through its official website or app. If unsure, call the ScamShield Helpline at 1799 (24/7)."},
    "zh": {"name": "中文",
           "high": "您好，谢谢您先来查证。这条信息有明显的诈骗迹象。\n\n请不要点击链接、不要回复、不要付款，也不要透露任何验证码。\n请封锁并举报对方。\n\n如果您已经付款或提供了银行资料，请立即拨打银行的防诈骗热线，然后报警。您也可以拨打 ScamShield 热线 1799（24小时）。",
           "medium": "您好，谢谢您先来查证。这条信息很可疑。\n\n在您通过官方网站或应用程序上的电话向有关机构核实之前，请不要点击链接、回复或付款。\n\n如有疑问，请拨打 ScamShield 热线 1799（24小时）。",
           "low": "您好，谢谢您来查证。目前没有发现明显的已知诈骗迹象，但这并不代表它是安全的。\n\n请不要透露验证码或密码，并通过官方网站或应用程序向有关机构核实。如有疑问，请拨打 ScamShield 热线 1799（24小时）。"},
    "ms": {"name": "Bahasa Melayu",
           "high": "Salam, terima kasih kerana menyemak dahulu. Mesej ini menunjukkan tanda-tanda kuat PENIPUAN.\n\nJANGAN tekan pautan, balas, bayar atau kongsi sebarang kod.\nSekat dan laporkan pengirim.\n\nJika anda sudah membayar atau memberi butiran bank, hubungi talian penipuan bank anda sekarang, kemudian buat laporan polis. Anda juga boleh menghubungi Talian Bantuan ScamShield di 1799 (24 jam).",
           "medium": "Salam, terima kasih kerana menyemak dahulu. Mesej ini MENCURIGAKAN.\n\nJangan tekan pautan, balas atau bayar sehingga anda menyemak sendiri dengan organisasi tersebut melalui nombor di laman web atau aplikasi rasminya.\n\nJika tidak pasti, hubungi Talian Bantuan ScamShield di 1799 (24 jam).",
           "low": "Salam, terima kasih kerana menyemak. Saya tidak menemui tanda jelas penipuan yang diketahui, tetapi ini TIDAK bermakna ia selamat.\n\nJangan kongsi OTP atau kata laluan, dan semak dengan organisasi tersebut melalui laman web atau aplikasi rasminya. Jika tidak pasti, hubungi ScamShield di 1799 (24 jam)."},
    "ta": {"name": "தமிழ்",
           "high": "வணக்கம், முதலில் சரிபார்த்ததற்கு நன்றி. இது மோசடி என்பதற்கான வலுவான அறிகுறிகள் உள்ளன.\n\nஇணைப்பை அழுத்த வேண்டாம், பதிலளிக்க வேண்டாம், பணம் செலுத்த வேண்டாம், எந்தக் குறியீட்டையும் பகிர வேண்டாம்.\nஅனுப்பியவரைத் தடுத்து, புகார் செய்யுங்கள்.\n\nஏற்கனவே பணம் செலுத்தியிருந்தால் அல்லது வங்கி விவரங்களைக் கொடுத்திருந்தால், உடனே உங்கள் வங்கியின் மோசடி உதவி எண்ணை அழைத்து, பிறகு காவல்துறையில் புகார் செய்யுங்கள். ScamShield உதவி எண் 1799 (24 மணி நேரமும்).",
           "medium": "வணக்கம், முதலில் சரிபார்த்ததற்கு நன்றி. இது சந்தேகத்திற்குரியதாக உள்ளது.\n\nஅதிகாரப்பூர்வ இணையதளம் அல்லது செயலியில் உள்ள எண்ணின் மூலம் நீங்களே சரிபார்க்கும் வரை இணைப்பை அழுத்தவோ, பதிலளிக்கவோ, பணம் செலுத்தவோ வேண்டாம்.\n\nசந்தேகம் இருந்தால், ScamShield உதவி எண் 1799-ஐ அழையுங்கள் (24 மணி நேரமும்).",
           "low": "வணக்கம், சரிபார்த்ததற்கு நன்றி. தெரிந்த மோசடிக்கான தெளிவான அறிகுறிகள் இல்லை, ஆனால் இது பாதுகாப்பானது என்று அர்த்தமல்ல.\n\nOTP அல்லது கடவுச்சொற்களைப் பகிர வேண்டாம். அதிகாரப்பூர்வ இணையதளம் அல்லது செயலி மூலம் சரிபார்க்கவும். சந்தேகம் இருந்தால், 1799-ஐ அழையுங்கள் (24 மணி நேரமும்)."},
}
