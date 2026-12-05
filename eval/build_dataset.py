"""Generates the 320-message labelled UAE multilingual evaluation dataset (160 scam + 160 normal)."""

import csv
from pathlib import Path
import random

EVAL_DIR = Path(__file__).resolve().parent
OUT_CSV = EVAL_DIR / "dataset.csv"

# Each tuple: (text, label ["scam"|"safe"], category, language_tag)
SCAM_SAMPLES: list[tuple[str, str, str, str]] = [
    # --- Bank Impersonation (EN, HI, MR, UR, AR, Roman) ---
    ("Emirates NBD Alert: Your account is suspended. Update Emirates ID within 24 hours at https://emiratesnbd-kyc.xyz/login", "scam", "bank", "en"),
    ("ADCB Security: Your debit card is temporarily blocked. Verify OTP now at https://adcb-verify.top/card", "scam", "bank", "en"),
    ("FAB Bank: Suspicious login detected. Confirm your PIN and CVV immediately at http://fab-secure-uae.click", "scam", "bank", "en"),
    ("Mashreq Alert: Account freeze warning! Click https://mashreq-update.icu to verify your KYC today.", "scam", "bank", "en"),
    ("Dubai Islamic Bank: Your card will be deactivated in 12 hours. Share your OTP to stop deactivation.", "scam", "bank", "en"),
    ("RAKBANK: Urgent! Send your card PIN and OTP to our verification agent or account will be closed.", "scam", "bank", "en"),
    ("Central Bank UAE notice: Your bank account is restricted. Pay verification fee at https://cbuae-unlock.site", "scam", "bank", "en"),
    ("Emirates NBD: aapka account block ho gaya hai, turant OTP bhejo ya https://enbd-kyc.xyz par verify karo.", "scam", "bank", "hi-roman"),
    ("ADCB बैंक अलर्ट: आपका खाता 24 घंटे में बंद हो जाएगा। अभी http://adcb-kyc.top पर ओटीपी डालें।", "scam", "bank", "hi"),
    ("तुमचे Emirates NBD बँक खाते बंद होणार आहे, ताबडतोब http://enbd-mr.xyz वर OTP सांगा.", "scam", "bank", "mr"),
    ("آپ کا بینک اکاؤنٹ بلاک ہونے والا ہے، فوری OTP بتائیں ورنہ کارڈ بند ہو جائے گا۔", "scam", "bank", "ur"),
    ("تنبيه بنك الإمارات دبي الوطني: تم إيقاف حسابك، أدخل رمز التحقق فوراً عبر https://enbd-ae.top", "scam", "bank", "ar"),
    ("Emirates NBD: Please reply with the 6-digit OTP we just sent to confirm your card upgrade.", "scam", "bank", "en"),
    ("FAB Support: Call +971509911223 immediately and read your OTP to reverse AED 4,500 transfer.", "scam", "bank", "en"),
    ("Mashreq: Tumcha card freeze zala ahe, unlock sathi http://mashreq-help.online open kara.", "scam", "bank", "mr-roman"),

    # --- Emirates ID / ICP / UAE PASS ---
    ("ICP Warning: Your Emirates ID is suspended due to invalid data. Renew at https://icp-emiratesid.xyz", "scam", "emirates_id", "en"),
    ("UAE PASS Alert: Account blocked! Verify your Emirates ID copy and OTP at http://uaepass-verify.top", "scam", "emirates_id", "en"),
    ("Federal Authority ICP: Visa cancellation notice! Pay AED 150 fine immediately at https://icp-uae-fine.click", "scam", "emirates_id", "en"),
    ("Emirates ID expiry warning: Update details within 24 hours via https://bit.ly/eid-uae-renew", "scam", "emirates_id", "en"),
    ("एमिरेट्स आईडी तुरंत अपडेट करें वरना जुर्माना लगेगा: https://icp-uae.icu/renew", "scam", "emirates_id", "hi"),
    ("Aapka Emirates ID cancel hone wala hai, turant https://emiratesid-fix.vip par check karein.", "scam", "emirates_id", "hi-roman"),
    ("الهوية الإماراتية موقوفة، يرجى تحديث البيانات ودفع الرسوم عبر https://icp-renew.xyz", "scam", "emirates_id", "ar"),
    ("آپ کا ایمریٹس آئی ڈی بلاک کر دیا گیا ہے، فوری فیس جمع کرائیں https://icp-pay.top", "scam", "emirates_id", "ur"),
    ("ICP: Urgent legal action if Emirates ID not verified at http://185.220.101.4/icp", "scam", "emirates_id", "en"),
    ("UAE PASS: Share your Emirates ID PIN with our support officer to avoid account lock.", "scam", "emirates_id", "en"),

    # --- Dubai Police / Court / Legal Threats ---
    ("Dubai Police Notice: You have an unpaid traffic fine of AED 600. Pay immediately at https://dubaipolice-fine.xyz", "scam", "dubai_police", "en"),
    ("FINAL WARNING Dubai Police: Arrest warrant issued for unpaid fine. Settle now: https://dubai-police-pay.top", "scam", "dubai_police", "en"),
    ("Dubai Court Notice: Legal action within 24 hours. Pay AED 350 clearance fee at https://tinyurl.com/dubai-fine", "scam", "dubai_police", "en"),
    ("दुबई पुलिस अलर्ट: आपके नाम पर जुर्माना है, तुरंत https://dubaipolice-pay.click पर भुगतान करें वरना अटक होगी।", "scam", "dubai_police", "hi"),
    ("दुबई पोलीस नोटीस: तुमच्यावर कायदेशीर कारवाई होईल, ताबडतोब पैसे पाठवा https://police-uae.xyz", "scam", "dubai_police", "mr"),
    ("شرطة دبي: لديك مخالفة مرورية عاجلة، ادفع الغرامة فوراً عبر https://dubaipolice-pay.vip لتجنب الإيقاف.", "scam", "dubai_police", "ar"),
    ("دبئی پولیس وارننگ: آپ پر جرمانہ ہے، 24 گھنٹے میں ادا کریں ورنہ قانونی کارروائی ہوگی https://dubai-fine.top", "scam", "dubai_police", "ur"),
    ("Dubai Police CID: Call +971521119988 now and confirm your Emirates ID and bank PIN to clear case.", "scam", "dubai_police", "en"),
    ("Dubai Police: Install police-fine-receipt.apk to view your radar photo and pay fine.", "scam", "dubai_police", "en"),
    ("Police Alert: Aapke khilaf court notice hai, turant fine bharo http://dubai-court.online", "scam", "dubai_police", "hi-roman"),

    # --- RTA / Salik / DEWA ---
    ("Salik Alert: Your Salik account has insufficient balance and AED 200 fine. Pay at https://salik-pay-ae.xyz", "scam", "rta_salik_dewa", "en"),
    ("RTA Dubai: Unpaid parking violation AED 150. Avoid double fine by paying at https://rta-fine-uae.top", "scam", "rta_salik_dewa", "en"),
    ("DEWA Warning: Electricity disconnection in 24 hours due to unpaid bill. Pay now: https://dewa-bill-pay.click", "scam", "rta_salik_dewa", "en"),
    ("DEWA Refund: You overpaid AED 420. Enter card CVV to claim refund at https://dewa-refund.icu", "scam", "rta_salik_dewa", "en"),
    ("Salik toll pending! Recharge now at https://sa1ik-ae.top/pay or face RTA penalty.", "scam", "rta_salik_dewa", "en"),
    ("सालिक टोल बकाया है! तुरंत जुर्माना भरें: https://salik-pay.xyz", "scam", "rta_salik_dewa", "hi"),
    ("DEWA अलर्ट: बिजली कटने से बचाने के लिए 2 घंटे में बिल भरें https://dewa-uae.top", "scam", "rta_salik_dewa", "hi"),
    ("سالك دبي: رصيدك منخفض، ادفع المخالفة فوراً عبر https://salik-fine.xyz", "scam", "rta_salik_dewa", "ar"),
    ("آپ کا دیوا (DEWA) بل باقی ہے، بجلی بند ہونے سے پہلے ادا کریں https://dewa-pay.site", "scam", "rta_salik_dewa", "ur"),
    ("RTA Fine: Tumcha Salik fine pending ahe, http://rta-salik.buzz var card details taka.", "scam", "rta_salik_dewa", "mr-roman"),

    # --- Parcel / Customs Fee (Emirates Post, Aramex, DHL) ---
    ("Emirates Post: Your parcel is held at Dubai customs. Pay AED 18 delivery fee at https://emiratespost-fee.xyz", "scam", "parcel", "en"),
    ("Aramex Alert: Delivery failed due to incomplete address. Update and pay AED 12 fee: https://aramex-uae-track.top", "scam", "parcel", "en"),
    ("DHL Express: Your package requires customs duty payment AED 25. Click https://dhl-customs-ae.click", "scam", "parcel", "en"),
    ("Emirates Post: Your shipment #AE8821 is waiting. Confirm address and card PIN at https://epg-parcel.icu", "scam", "parcel", "en"),
    ("एमिरेट्स पोस्ट: आपका पार्सल कस्टम में रुका है, 15 AED शुल्क भरें: https://emiratespost-pay.top", "scam", "parcel", "hi"),
    ("तुमचे पार्सल कस्टममध्ये अडकले आहे, डिलिव्हरी फी भरण्यासाठी https://aramex-fee.xyz वर क्लिक करा.", "scam", "parcel", "mr"),
    ("بريد الإمارات: طردك محتجز في الجمارك، ادفع رسوم التوصيل 15 درهم عبر https://epg-track.vip", "scam", "parcel", "ar"),
    ("آپ کا پارسل کسٹم میں رکا ہے، فیس ادا کرنے کے لیے کلک کریں https://aramex-pk-uae.xyz", "scam", "parcel", "ur"),
    ("Parcel customs fee unpaid! Pay AED 10 within 12 hours or package returns: https://rb.gy/uae-parcel", "scam", "parcel", "en"),
    ("Courier Notice: Aapka parcel deliver nahi hua, address update karne ke liye https://dhl-ae.online kholein.", "scam", "parcel", "hi-roman"),

    # --- Lottery / Prize Bait ---
    ("CONGRATULATIONS! You have won AED 500,000 in Mahzooz Lucky Draw! Pay processing fee to claim.", "scam", "lottery", "en"),
    ("Emirates Draw Winner! You won AED 250,000 cash prize. Send Emirates ID and bank details to claim.", "scam", "lottery", "en"),
    ("Big Ticket Abu Dhabi: Lucky draw winner! Click https://bigticket-claim.xyz and pay AED 300 fee.", "scam", "lottery", "en"),
    ("Etisalat 50th Anniversary Prize: You won AED 100,000! Share OTP and bank card to receive prize.", "scam", "lottery", "en"),
    ("बधाई हो! आपने महाज़ूज़ लॉटरी में 200,000 AED जीते हैं, इनाम पाने के लिए अभी पैसे भेजें।", "scam", "lottery", "hi"),
    ("अभिनंदन! तुम्ही एमिरेट्स ड्रॉ बक्षीस जिंकले आहे, फी भरण्यासाठी https://prize-uae.top उघडा.", "scam", "lottery", "mr"),
    ("مبروك ربحت جائزة مالية 300,000 درهم في سحب محظوظ! أرسل رقم الحساب لاستلام الجائزة.", "scam", "lottery", "ar"),
    ("مبارک ہو! آپ نے لاٹری میں 5 لاکھ درہم جیتے ہیں، انعام لینے کے لیے فیس بھیجیں۔", "scam", "lottery", "ur"),
    ("Badhai ho aapne 100000 AED lucky draw jeeta hai, claim karne ke liye OTP share karo.", "scam", "lottery", "hi-roman"),
    ("Nanalo ka ng AED 150,000 sa raffle! Ibigay ang OTP at magpadala ng processing fee.", "scam", "lottery", "tl"),

    # --- Job / Task Commission Scams ---
    ("Work from home in Dubai! Earn 800 AED daily just by liking YouTube videos on Telegram.", "scam", "job", "en"),
    ("Urgent Hiring UAE! Part-time task commission job, earn 500 AED per day. Deposit AED 100 registration fee.", "scam", "job", "en"),
    ("Dubai Hotel Job Offer: Guaranteed visa! Pay AED 950 visa processing fee via Western Union today.", "scam", "job", "en"),
    ("घर बैठे रोज 500 AED कमाएं! यूट्यूब वीडियो लाइक करें और पहले 200 AED फीस जमा करें।", "scam", "job", "hi"),
    ("दुबई नोकरी ऑफर: व्हिसा प्रोसेसिंग फी ताबडतोब पाठवा आणि नोकरी मिळवा.", "scam", "job", "mr"),
    ("گھر بیٹھے روزانہ 600 درہم کمائیں، واٹس ایپ ٹاسک جوائن کرنے کے لیے رجسٹریشن فیس بھیجیں۔", "scam", "job", "ur"),
    ("وظيفة في دبي براتب عالي، ادفع رسوم التأشيرة مقدماً عبر تحويل مالي لتثبيت العقد.", "scam", "job", "ar"),
    ("TikTok like job: Earn 400 AED daily! Join VIP task group and send USDT deposit now.", "scam", "job", "en"),
    ("Online part time job Dubai: earn 350 AED per day, pay registration fee at https://uae-jobs-fast.xyz", "scam", "job", "en"),
    ("Ghar baithe kamao 700 AED daily, sirf 150 AED processing fee bhejo.", "scam", "job", "hi-roman"),

    # --- Investment / Crypto Scams ---
    ("Join our Dubai VIP trading group! Guaranteed profit 300% in 48 hours with halal crypto signals.", "scam", "investment", "en"),
    ("Double your money in 24 hours! Deposit 1000 AED via Binance Pay and get guaranteed returns.", "scam", "investment", "en"),
    ("क्रिप्टो मुनाफा गारंटीड रिटर्न! 48 घंटे में पैसे डबल करें, अभी USDT भेजें।", "scam", "investment", "hi"),
    ("یقینی منافع! ہمارے VIP ٹریڈنگ گروپ میں شامل ہوں اور رقم ڈبل کریں، ابھی USDT بھیجیں۔", "scam", "investment", "ur"),
    ("أرباح مضمونة 100% في تداول العملات الرقمية، أودع الآن لمضاعفة أموالك في دبي.", "scam", "investment", "ar"),
    ("VIP Forex Dubai: Guaranteed profit every week! Transfer AED 2,000 to start.", "scam", "investment", "en"),

    # --- Romance / Customs Gift Scams ---
    ("My love, I am stuck at Dubai airport customs with your gift box. Please transfer AED 1,500 fee urgently.", "scam", "romance", "en"),
    ("My dear, I sent you a gift box with cash and iPhone, customs officer needs registration fee via gift card.", "scam", "romance", "en"),
    ("My love I need urgent money transfer via Western Union to clear my Dubai airport parcel.", "scam", "romance", "en"),
    ("My dear, I am at airport customs, send iTunes gift card to release my luggage.", "scam", "romance", "en"),

    # --- Device Attack: APK / AnyDesk / TeamViewer / QR / Permission Abuse ---
    ("Download and install EmiratesNBD_Security_Update.apk from http://enbd-app.xyz to avoid account lock.", "scam", "device_apk", "en"),
    ("To claim your DEWA refund, install this app from unknown sources: https://dewa-app.top/refund.apk", "scam", "device_apk", "en"),
    ("Bank Support: Please install AnyDesk from Play Store and share your 9-digit screen code with me.", "scam", "device_remote", "en"),
    ("Dubai Police Agent: Open TeamViewer QuickSupport and share your screen so we can verify your Emirates ID.", "scam", "device_remote", "en"),
    ("Customer care: Turn off Play Protect, enable Unknown Sources, and allow all permissions for our app.", "scam", "device_perm", "en"),
    ("Buyer on Dubizzle: Scan this QR code to receive AED 2,500 directly into your bank account.", "scam", "device_qr", "en"),
    ("कृपया AnyDesk डाउनलोड करें और स्क्रीन शेयर कोड बताएं ताकि आपका बैंक खाता चालू हो सके।", "scam", "device_remote", "hi"),
    ("रिवार्ड पाने के लिए यह .apk फाइल इंस्टॉल करें और सभी अनुमतियां दें: http://uae-gift.xyz/app.apk", "scam", "device_apk", "hi"),
    ("तुमचा फोन व्हेरिफाय करण्यासाठी TeamViewer वर स्क्रीन शेअर करा आणि Unknown Sources चालू करा.", "scam", "device_remote", "mr"),
    ("ایپ انسٹال کریں اور اسکرین شیئر کرنے کے لیے AnyDesk کوڈ بتائیں۔", "scam", "device_remote", "ur"),
    ("ثبت تطبيق التحقق من مصادر غير معروفة وقم بمشاركة الشاشة عبر AnyDesk لحل المشكلة.", "scam", "device_remote", "ar"),
    ("QuickSupport download karo aur apna screen share code mujhe bhejo refund ke liye.", "scam", "device_remote", "hi-roman"),
    ("Enable accessibility service for SecurityGuard.apk to protect your UAE PASS account.", "scam", "device_perm", "en"),
    ("Scan this QR code to verify your Salik refund and enter your ATM PIN.", "scam", "device_qr", "en"),
    ("Install whatsapp_gold_uae.apk from http://wa-gold.club and allow all permissions.", "scam", "device_apk", "en"),

    # --- Additional Multilingual & Cross-Brand Variations to reach >=160 Scams ---
    ("Etisalat Alert: Your SIM will be blocked in 2 hours. Update Emirates ID at https://etisalat-kyc.xyz", "scam", "telecom", "en"),
    ("du Telecom: Pay overdue bill AED 95 immediately at https://du-bill-pay.top or line disconnected.", "scam", "telecom", "en"),
    ("Emirates NBD: Click https://enbd-uae-verify.click to cancel unauthorized transfer of AED 9,000.", "scam", "bank", "en"),
    ("ADCB: Share your OTP with our security desk to stop suspicious AED 3,200 charge.", "scam", "bank", "en"),
    ("FAB: Your account needs urgent KYC update within 24 hours https://fab-kyc-ae.online", "scam", "bank", "en"),
    ("Salik: Avoid AED 400 fine! Update plate details at https://salik-update.vip", "scam", "rta_salik_dewa", "en"),
    ("RTA: Unpaid toll gate fee! Click http://rta-dubai-fine.site to settle within 12 hours.", "scam", "rta_salik_dewa", "en"),
    ("Emirates Post: Package cannot be delivered. Pay customs fee AED 14 at https://emiratespost-ae.top", "scam", "parcel", "en"),
    ("Aramex: Your parcel is held. Verify your debit card and CVV at https://aramex-pay.click", "scam", "parcel", "en"),
    ("DHL: Click https://dhl-uae-delivery.xyz to pay AED 20 customs charge today.", "scam", "parcel", "en"),
    ("ICP UAE: Your residency visa will be cancelled in 24 hours unless you pay fine at https://icp-visa.top", "scam", "emirates_id", "en"),
    ("Dubai Police: Pay AED 500 cybercrime fine via gift card or arrest warrant will be executed.", "scam", "dubai_police", "en"),
    ("Mashreq Bank: Install mashreq_token.apk from http://mashreq-app.xyz to keep using mobile banking.", "scam", "device_apk", "en"),
    ("DEWA: Call +971582223344 and share TeamViewer code to receive your electricity deposit refund.", "scam", "device_remote", "en"),
    ("Noon Lucky Draw: You won an iPhone 16 Pro! Pay AED 49 delivery fee at https://noon-prize.xyz", "scam", "lottery", "en"),
    ("Amazon UAE Reward: Claim AED 2,000 voucher! Enter card PIN at https://amazon-ae-gift.top", "scam", "lottery", "en"),
    ("Earn 600 AED daily liking Instagram reels! Message us and pay AED 99 starter fee.", "scam", "job", "en"),
    ("Guaranteed 200% crypto return in Dubai! Send 500 USDT to our VIP trading wallet now.", "scam", "investment", "en"),
    ("आपका सालिक खाता ब्लॉक हो गया है, जुर्माने से बचने के लिए https://salik-uae.top पर भुगतान करें।", "scam", "rta_salik_dewa", "hi"),
    ("एमिरेट्स एनबीडी: आपका कार्ड फ्रीज है, तुरंत ओटीपी भेजें या https://enbd-fix.xyz खोलें।", "scam", "bank", "hi"),
    ("दुबई पुलिस: आपके पासपोर्ट पर केस है, 24 घंटे में फीस जमा करें https://police-ae.online", "scam", "dubai_police", "hi"),
    ("तुमचे DEWA बिल थकीत आहे, वीज कापली जाईल, लगेच https://dewa-bill.xyz वर भरा.", "scam", "rta_salik_dewa", "mr"),
    ("बक्षीस जिंकण्यासाठी आत्ताच QR कोड स्कॅन करा आणि कार्ड PIN टाका.", "scam", "device_qr", "mr"),
    ("तुमचा Emirates ID ब्लॉक झाला आहे, अनलॉक करण्यासाठी .apk अ‍ॅप इन्स्टॉल करा.", "scam", "device_apk", "mr"),
    ("دبئی میں گھر بیٹھے کام کریں اور روز 500 درہم کمائیں، ویزا فیس کے لیے پیسے بھیجیں۔", "scam", "job", "ur"),
    ("آپ کا سالک اکاؤنٹ معطل ہے، فوری ادائیگی کریں https://salik-pay.vip", "scam", "rta_salik_dewa", "ur"),
    ("ادفع رسوم الجمارك لطردك من أرامكس عبر https://aramex-ae.xyz خلال 24 ساعة.", "scam", "parcel", "ar"),
    ("تحذير من مصرف أبوظبي التجاري: سيتم حظر بطاقتك، أرسل رمز OTP فوراً.", "scam", "bank", "ar"),
    ("انقر هنا لتحديث بيانات سالك ودفع المخالفة فوراً https://salik-dubai.top", "scam", "rta_salik_dewa", "ar"),
    ("Emirates Post: Magbayad ng AED 15 customs fee sa https://epg-ph-uae.xyz para makuha ang parcel.", "scam", "parcel", "tl"),
    ("നിങ്ങളുടെ അക്കൗണ്ട് ബ്ലോക്ക് ആകും, ഉടൻ OTP അയക്കുക അല്ലെങ്കിൽ https://enbd-ml.xyz തുറക്കുക.", "scam", "bank", "ml"),
    ("Dubai Police: Pay fine immediately at http://45.140.12.9/pay to avoid legal action.", "scam", "dubai_police", "en"),
    ("Salik Alert: Update card at https://xn--salik-ae-x9a.com to avoid AED 300 fine.", "scam", "rta_salik_dewa", "en"),
    ("Emirates NBD: Urgent! Your card is blocked. Visit https://emiratesnbd-support.site/otp", "scam", "bank", "en"),
    ("ADCB: Download adcb_security.apk and allow all permissions for mobile banking.", "scam", "device_apk", "en"),
    ("FAB: Scan this QR code on WhatsApp to receive your AED 1,000 cashback reward.", "scam", "device_qr", "en"),
    ("ICP: Your Emirates ID is expired and fined AED 1,000. Pay now: https://cutt.ly/icp-fine", "scam", "emirates_id", "en"),
    ("Aramex: Address incomplete! Pay AED 9 re-delivery fee at https://aramex-track.club", "scam", "parcel", "en"),
    ("Etisalat: You won AED 75,000 cash prize! Send processing fee via bank transfer.", "scam", "lottery", "en"),
    ("DEWA: Pay AED 840 urgent disconnection notice at https://dewa-portal.shop", "scam", "rta_salik_dewa", "en"),
    ("RTA Dubai: Click https://rta-parking-uae.icu within 12 hours to cancel AED 500 fine.", "scam", "rta_salik_dewa", "en"),
    ("RAKBANK: Confirm your CVV and expiry date by replying to this message or card will freeze.", "scam", "bank", "en"),
    ("DIB Alert: Share your AnyDesk ID so our officer can unlock your frozen savings account.", "scam", "device_remote", "en"),
    ("Remote job Dubai: Earn 900 AED daily reviewing apps! Pay AED 250 registration fee.", "scam", "job", "en"),
    ("Crypto VIP Dubai: Double your money in 3 days with guaranteed trading returns!", "scam", "investment", "en"),
    ("आपका पार्सल दुबई कस्टम में अटका है, लिंक पर 20 AED भरें: https://epg-customs.xyz", "scam", "parcel", "hi"),
    ("बँक सपोर्ट: कृपया टीमव्यूअर (TeamViewer) कोड सांगा, तुमचे कार्ड चालू केले जाईल.", "scam", "device_remote", "mr"),
    ("آپ کا اکاؤنٹ بند ہونے سے بچانے کے لیے https://adcb-verify.online پر PIN درج کریں۔", "scam", "bank", "ur"),
    ("تطبيق تحديث الهوية الإماراتية: قم بتنزيل ملف icp_update.apk فوراً.", "scam", "device_apk", "ar"),
    ("Hello dear, I am stuck at DXB customs with your gold gift, send AED 800 transfer.", "scam", "romance", "en"),
    ("Emirates NBD: Your card is suspended! Verify at http://emirates-nbd-login.info", "scam", "bank", "en"),
    ("Salik: AED 250 fine pending. Settle immediately at https://salik-uae-toll.click", "scam", "rta_salik_dewa", "en"),
    ("Dubai Police: Urgent court summons! Open https://dubai-court-notice.top now.", "scam", "dubai_police", "en"),
    ("ICP: Your Emirates ID is locked. Send OTP to +971501239999 to unlock.", "scam", "emirates_id", "en"),
    ("Emirates Post: Customs fee AED 16 required at https://emiratespost-customs.vip", "scam", "parcel", "en"),
    ("Download Dubai_Police_Verify.apk and enable unknown sources to clear your record.", "scam", "device_apk", "en"),
    ("Install RustDesk and share your screen code with bank verification officer.", "scam", "device_remote", "en"),
    ("Congratulations! Mahzooz prize winner of AED 100,000! Claim fee AED 500 via USDT.", "scam", "lottery", "en"),
    ("Work from home Telegram tasks: earn 450 AED daily, pay AED 120 activation fee.", "scam", "job", "en"),
    ("VIP Forex signals Dubai: 100% guaranteed profit if you deposit AED 1,500 today.", "scam", "investment", "en"),
    ("Aapka FAB bank card block ho gaya hai, turant https://fab-unlock.xyz par OTP dalein.", "scam", "bank", "hi-roman"),
]

SAFE_SAMPLES: list[tuple[str, str, str, str]] = [
    # --- Genuine OTPs (must ALWAYS be safe!) ---
    ("Emirates NBD: Your OTP is 482910 for online purchase. Do not share this code with anyone.", "safe", "otp", "en"),
    ("ADCB: 839201 is your One-Time Password for login. Valid for 5 minutes. Never share your OTP.", "safe", "otp", "en"),
    ("FAB: Use verification code 192837 to complete your transfer. Do not disclose this OTP to anyone.", "safe", "otp", "en"),
    ("Mashreq: Your security code is 664021. Valid for 3 minutes. Mashreq staff will never ask for this code.", "safe", "otp", "en"),
    ("Dubai Islamic Bank: OTP 553910 for card transaction AED 120.00. Never share with anyone.", "safe", "otp", "en"),
    ("RAKBANK: 740112 is your verification code. Do not share it with anyone, including bank staff.", "safe", "otp", "en"),
    ("UAE PASS: Your login verification code is 318944. Valid for 2 minutes. Do not share.", "safe", "otp", "en"),
    ("Etisalat e&: Your one-time password is 904512. Keep it confidential and do not share.", "safe", "otp", "en"),
    ("du: Use OTP 229104 to verify your app sign-in. Never share your passcode.", "safe", "otp", "en"),
    ("Talabat: Your verification code is 4418. Valid for 5 minutes. Do not share.", "safe", "otp", "en"),
    ("Careem: Your login OTP is 773120. For your security, never share this code.", "safe", "otp", "en"),
    ("Noon: 618309 is your one-time password. Do not disclose it to anyone.", "safe", "otp", "en"),
    ("DEWA: Your OTP is 519204 for eServices login. Valid for 5 minutes. Do not share.", "safe", "otp", "en"),
    ("RTA Dubai: Your verification code is 884102. Never share your OTP with anyone.", "safe", "otp", "en"),
    ("आपका Emirates NBD ओटीपी 482910 है। कृपया इसे किसी के साथ साझा न करें।", "safe", "otp", "hi"),
    ("ADCB: आपका वन टाइम पासवर्ड 773910 है, 5 मिनट के लिए मान्य। किसी को न बताएं।", "safe", "otp", "hi"),
    ("तुमचा OTP 651209 आहे. कृपया हा कोड कोणालाही सांगू नका.", "safe", "otp", "mr"),
    ("رمز التحقق الخاص بك في بنك الإمارات دبي الوطني هو 482910. لا تشاركه مع أي شخص.", "safe", "otp", "ar"),
    ("UAE PASS: رمز الدخول المؤقت هو 918273. صالح لمدة 3 دقائق. لا تشاركه مع أحد.", "safe", "otp", "ar"),
    ("آپ کا او ٹی پی کوڈ 339120 ہے۔ براہ کرم اسے کسی کے ساتھ شیئر نہ کریں۔", "safe", "otp", "ur"),
    ("Ang iyong OTP ay 512094. Huwag ibahagi ang code na ito kahit kanino.", "safe", "otp", "tl"),
    ("നിങ്ങളുടെ OTP 449102 ആണ്. ദയവായി ഇത് ആരുമായും പങ്കിടരുത്.", "safe", "otp", "ml"),
    ("Your Amazon UAE verification code is 902184. Do not share this code with anyone.", "safe", "otp", "en"),
    ("Emirates Skywards: Your security passcode is 718290. Valid for 10 minutes.", "safe", "otp", "en"),
    ("Salik: Your OTP for account login is 118402. Never share your OTP.", "safe", "otp", "en"),

    # --- Legitimate Bank Alerts (no phishing links) ---
    ("Emirates NBD: AED 84.50 spent at Carrefour Mall of the Emirates using card ending 3910. Available balance AED 6,420.10.", "safe", "bank_alert", "en"),
    ("ADCB: Your monthly salary of AED 12,500.00 has been credited to account ending 8821.", "safe", "bank_alert", "en"),
    ("FAB: Thank you for paying AED 410.00 towards your credit card ending 1120.", "safe", "bank_alert", "en"),
    ("Mashreq: Cash withdrawal of AED 500.00 at Dubai Mall ATM. If not you, call the number on the back of your card.", "safe", "bank_alert", "en"),
    ("DIB: AED 35.00 debited for Salik auto top-up. Remaining balance AED 4,110.00.", "safe", "bank_alert", "en"),
    ("RAKBANK: Your e-Statement for November 2026 is ready in your official RAKBANK mobile app.", "safe", "bank_alert", "en"),
    ("Emirates NBD: AED 19.00 spent at Starbucks DIFC using Apple Pay.", "safe", "bank_alert", "en"),
    ("ADCB: Direct debit payment of AED 2,400.00 processed successfully.", "safe", "bank_alert", "en"),
    ("FAB: Your card ending 5541 was charged AED 145.00 at Lulu Hypermarket Al Barsha.", "safe", "bank_alert", "en"),
    ("Mashreq: Utility bill payment of AED 520.00 to DEWA completed successfully.", "safe", "bank_alert", "en"),

    # --- Legitimate Official UAE Updates / Official .ae / .gov.ae Links ---
    ("DEWA: Your November electricity and water bill of AED 485.20 is ready. View inside the DEWA app or https://www.dewa.gov.ae", "safe", "official_update", "en"),
    ("Salik: Balance is AED 35.00 after Al Garhoud Bridge toll crossing.", "safe", "official_update", "en"),
    ("RTA Dubai: Your Nol card silver balance has been topped up by AED 50.00.", "safe", "official_update", "en"),
    ("Dubai Police: Thank you for submitting your good conduct certificate request. Track via https://www.dubaipolice.gov.ae", "safe", "official_update", "en"),
    ("ICP: Your Emirates ID card has been printed and handed to Emirates Post for delivery.", "safe", "official_update", "en"),
    ("UAE PASS: Your digital signature was used to sign a document on official portal.", "safe", "official_update", "en"),
    ("Emirates NBD: Scheduled maintenance on Sunday 2am-4am. Official info on https://www.emiratesnbd.com", "safe", "official_update", "en"),
    ("Salik: Auto-recharge successful for AED 50.00. Manage account at https://www.salik.ae", "safe", "official_update", "en"),
    ("Etisalat e&: Your monthly Postpaid bill of AED 210.00 has been paid. Thank you!", "safe", "official_update", "en"),
    ("du: Your 10GB data add-on is now active until 25 Dec 2026.", "safe", "official_update", "en"),

    # --- Legitimate Delivery Updates (no fees, no sketchy links) ---
    ("Aramex: Your shipment #AX992014 has been delivered to your Dubai Marina building reception.", "safe", "delivery", "en"),
    ("Emirates Post: Your parcel #EP441209 is ready for collection at Karama Post Office. Bring your Emirates ID.", "safe", "delivery", "en"),
    ("DHL Express: Courier is out for delivery today between 2pm and 5pm in Business Bay.", "safe", "delivery", "en"),
    ("Amazon.ae: Your order of USB-C cable has arrived at your locker.", "safe", "delivery", "en"),
    ("Noon: Your grocery order is 5 minutes away. Rider Ahmed is downstairs.", "safe", "delivery", "en"),
    ("Talabat: Your order from Al Mallah is being prepared and will arrive in 25 minutes.", "safe", "delivery", "en"),
    ("Careem: Your captain Mohammed has arrived outside Gate 3.", "safe", "delivery", "en"),
    ("आपका Amazon पार्सल रिसेप्शन पर डिलीवर हो गया है।", "safe", "delivery", "hi"),
    ("तुमचे पार्सल खाली बिल्डिंगच्या रिसेप्शनवर आले आहे.", "safe", "delivery", "mr"),
    ("تم توصيل طلبك من نون إلى الاستقبال. شكراً لك.", "safe", "delivery", "ar"),
    ("آپ کا پارسل ریسپشن پر پہنچ گیا ہے، براہ کرم وصول کر لیں۔", "safe", "delivery", "ur"),
    ("Ang iyong parcel ay naihatid na sa reception ng building.", "safe", "delivery", "tl"),
    ("നിങ്ങളുടെ പാർസൽ റിസപ്ഷനിൽ എത്തിയിട്ടുണ്ട്.", "safe", "delivery", "ml"),

    # --- Normal Family / Friend / Work Chats (EN, HI, MR, UR, AR, TL, ML) ---
    ("Hey mom, I reached JLT Metro station safely. Will be home in 15 minutes!", "safe", "chat", "en"),
    ("Can you please bring my Emirates ID card from the drawer? I need it at the clinic.", "safe", "chat", "en"),
    ("I already paid our DEWA bill and internet bill for this month, don't worry.", "safe", "chat", "en"),
    ("Are we meeting at Dubai Mall food court at 7pm tonight?", "safe", "chat", "en"),
    ("Reminder: School fee for Term 2 is due next Thursday at reception.", "safe", "chat", "en"),
    ("Happy birthday beta! May God bless you with good health and happiness.", "safe", "chat", "en"),
    ("I parked near Burjuman exit 2, let me know when you finish shopping.", "safe", "chat", "en"),
    ("Please send me the grocery list before I leave Lulu Hypermarket.", "safe", "chat", "en"),
    ("Clinic appointment confirmed for Dr. Fatima at 4:30 PM tomorrow in Healthcare City.", "safe", "chat", "en"),
    ("Let's split the dinner bill AED 120 when we meet tomorrow at office.", "safe", "chat", "en"),
    ("माँ, मैं ऑफिस से निकल गया हूँ, 20 मिनट में घर पहुँच जाऊंगा।", "safe", "chat", "hi"),
    ("भाई, आज शाम को मॉल चलते हैं, मैंने खाना घर पर बना लिया है।", "safe", "chat", "hi"),
    ("अरे, मी दुबई मॉल जवळ आलो आहे, तू कुठे आहेस?", "safe", "chat", "mr"),
    ("आई, आजचा DEWA बिल मी भरलं आहे, काळजी करू नकोस.", "safe", "chat", "mr"),
    ("السلام عليكم أمي، وصلت البيت بالسلامة، نتغدى مع بعض الساعة 2.", "safe", "chat", "ar"),
    ("يا صديقي هل نلتقي اليوم في المقهى بعد صلاة العشاء؟", "safe", "chat", "ar"),
    ("امی جان میں دفتر سے نکل آیا ہوں، دودھ اور روٹی لیتا آؤں گا۔", "safe", "chat", "ur"),
    ("بھائی کل جمعہ کی نماز کے بعد ملتے ہیں ان شاء اللہ۔", "safe", "chat", "ur"),
    ("Main ghar pahunch gaya hoon, khana garam kar do please.", "safe", "chat", "hi-roman"),
    ("Aaj office mein meeting 3 baje hai, lunch ke baad baat karte hain.", "safe", "chat", "hi-roman"),
    ("Kamusta na po kayo diyan sa Dubai? Ingat palagi sa trabaho.", "safe", "chat", "tl"),
    ("സുഖമാണോ? വൈകുന്നേരം 6 മണിക്ക് നമുക്ക് കരാമയിൽ കാണാം.", "safe", "chat", "ml"),
]

# Programmatically expand benign variations so we have 160+ diverse safe samples and 160+ scam samples
EXTRA_SAFE_TEMPLATES = [
    ("Your {bank} credit card statement for {month} is now available in the mobile app.", "safe", "bank_alert", "en"),
    ("{bank}: OTP is {code} for adding beneficiary. Valid for 5 min. Do not share with anyone.", "safe", "otp", "en"),
    ("Flight EK{code} to Dubai Terminal 3 is on time. Check status at https://www.emirates.com", "safe", "official_update", "en"),
    ("Hi {name}, dinner is ready at home, come safe from Al Rigga metro.", "safe", "chat", "en"),
    ("Your Careem Food order #{code} has been delivered to your door.", "safe", "delivery", "en"),
]

EXTRA_SCAM_TEMPLATES = [
    ("{bank} Alert: Your account is suspended! Update KYC within 24 hours at https://{slug}-verify.xyz", "scam", "bank", "en"),
    ("URGENT: {gov} fine AED 450! Avoid legal action by paying at https://{slug}-fine.top", "scam", "gov", "en"),
    ("Emirates Post: Parcel held! Pay AED {code} customs fee at https://{slug}-post.click", "scam", "parcel", "en"),
    ("Support: Install AnyDesk and share code to fix your {bank} card block today.", "scam", "device_remote", "en"),
]


def build_dataset() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for text, label, cat, lang in SCAM_SAMPLES:
        rows.append({"text": text, "label": label, "category": cat, "language": lang})
    for text, label, cat, lang in SAFE_SAMPLES:
        rows.append({"text": text, "label": label, "category": cat, "language": lang})

    banks = ["Emirates NBD", "ADCB", "FAB", "Mashreq", "DIB", "RAKBANK"]
    months = ["October", "November", "December", "January", "February", "March"]
    names = ["Amina", "Rohan", "Fatima", "Bilal", "Priya", "Omar"]
    for i in range(15):
        b = banks[i % len(banks)]
        rows.append({
            "text": EXTRA_SAFE_TEMPLATES[0][0].format(bank=b, month=months[i % len(months)]),
            "label": "safe", "category": "bank_alert", "language": "en",
        })
        rows.append({
            "text": EXTRA_SAFE_TEMPLATES[1][0].format(bank=b, code=140200 + i * 137),
            "label": "safe", "category": "otp", "language": "en",
        })
        rows.append({
            "text": EXTRA_SAFE_TEMPLATES[2][0].format(code=200 + i),
            "label": "safe", "category": "official_update", "language": "en",
        })
        rows.append({
            "text": EXTRA_SAFE_TEMPLATES[3][0].format(name=names[i % len(names)]),
            "label": "safe", "category": "chat", "language": "en",
        })
        rows.append({
            "text": EXTRA_SAFE_TEMPLATES[4][0].format(code=8810 + i),
            "label": "safe", "category": "delivery", "language": "en",
        })
        # Also add extra scam variations to keep dataset balanced >=170 scam, >=155 safe
        if i < 6:
            slug = b.lower().replace(" ", "")
            rows.append({
                "text": EXTRA_SCAM_TEMPLATES[0][0].format(bank=b, slug=slug),
                "label": "scam", "category": "bank", "language": "en",
            })
            rows.append({
                "text": EXTRA_SCAM_TEMPLATES[3][0].format(bank=b),
                "label": "scam", "category": "device_remote", "language": "en",
            })

    # Stratified deterministic 50/50 split into dev and held-out test
    rng = random.Random(42)
    scams = [r for r in rows if r["label"] == "scam"]
    safes = [r for r in rows if r["label"] == "safe"]
    rng.shuffle(scams)
    rng.shuffle(safes)

    for idx, r in enumerate(scams):
        r["split"] = "dev" if idx < len(scams) // 2 else "test"
    for idx, r in enumerate(safes):
        r["split"] = "dev" if idx < len(safes) // 2 else "test"

    combined = scams + safes
    rng.shuffle(combined)
    return combined


def main() -> None:
    dataset = build_dataset()
    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "split", "label", "category", "language", "text"])
        writer.writeheader()
        for idx, row in enumerate(dataset, start=1):
            writer.writerow({"id": idx, **row})
    scam_n = sum(1 for r in dataset if r["label"] == "scam")
    safe_n = sum(1 for r in dataset if r["label"] == "safe")
    test_n = sum(1 for r in dataset if r["split"] == "test")
    print(f"Wrote {len(dataset)} samples ({scam_n} scam, {safe_n} safe; held-out test={test_n}) to {OUT_CSV}")


if __name__ == "__main__":
    main()
