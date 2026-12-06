import type { LanguageCode } from '../types.ts';

export interface UiCopy {
  brand: string;
  navAnalyzer: string;
  navHowItWorks: string;
  navSafetyGuide: string;
  navRecovery: string;
  primaryCta: string;
  kicker: string;
  heroTitle: string;
  heroSubtitle: string;
  tabText: string;
  tabUrl: string;
  tabEmail: string;
  tabImage: string;
  simpleModeLabel: string;
  aiPhrasingLabel: string;
  textLabel: string;
  urlLabel: string;
  emailLabel: string;
  imageLabel: string;
  imageChooseBtn: string;
  imageCaptionLabel: string;
  tryExamples: string;
  clearBtn: string;
  analyzeBtn: string;
  analyzingBtn: string;
  simpleSafe: string;
  simpleVerify: string;
  simpleNotSafe: string;
  simpleClickedBtn: string;
  simpleCall1930: string;
  incidentTitle: string;
  incidentHide: string;
  doHeading: string;
  dontHeading: string;
  reportingHeading: string;
  alreadyClickedLink: string;
}

export const UI_TRANSLATIONS: Record<LanguageCode, UiCopy> = {
  en: {
    brand: 'AI Scam Shield',
    navAnalyzer: 'Analyzer',
    navHowItWorks: 'How It Works',
    navSafetyGuide: 'Safety Guide',
    navRecovery: 'Recovery Help',
    primaryCta: 'Check a Message',
    kicker: 'Privacy-first scam checker · No raw messages stored · India helpline 1930 ready',
    heroTitle: 'Check suspicious messages, links, emails, and QR screenshots before acting',
    heroSubtitle:
      'Paste an SMS, website link, raw email headers, or upload a screenshot/QR code. AI Scam Shield highlights red flags, identifies manipulation tactics, and guides you safely.',
    tabText: 'Text / SMS',
    tabUrl: 'Website Link',
    tabEmail: 'Email Headers',
    tabImage: 'Screenshot / QR',
    simpleModeLabel: 'Simple mode (large verdict)',
    aiPhrasingLabel: 'AI plain-language phrasing',
    textLabel: 'Paste suspicious SMS, WhatsApp message, or offer text',
    urlLabel: 'Paste website URL to inspect safely (never opened on your device)',
    emailLabel: 'Paste raw email headers and message body (From, Reply-To, Authentication-Results)',
    imageLabel: 'Upload a PNG, JPEG, or WebP screenshot or QR code (max 5 MB)',
    imageChooseBtn: 'Choose Screenshot / QR',
    imageCaptionLabel: 'Optional accompanying message text (or paste text from the screenshot)',
    tryExamples: 'Try examples:',
    clearBtn: 'Clear',
    analyzeBtn: 'Analyze Risk',
    analyzingBtn: 'Analyzing...',
    simpleSafe: 'SAFE TO READ',
    simpleVerify: 'VERIFY FIRST',
    simpleNotSafe: 'NOT SAFE — DO NOT ACT',
    simpleClickedBtn: 'I Already Clicked or Paid',
    simpleCall1930: 'Call Helpline 1930',
    incidentTitle: 'Already Clicked a Link or Sent Money? Follow These Steps Now',
    incidentHide: 'Hide',
    doHeading: 'Recommended Actions (Do)',
    dontHeading: 'Avoid These Traps (Don’t)',
    reportingHeading: 'Official Reporting Channels',
    alreadyClickedLink: 'I already clicked or paid',
  },
  hi: {
    brand: 'AI Scam Shield',
    navAnalyzer: 'जांच टूल',
    navHowItWorks: 'कैसे काम करता है',
    navSafetyGuide: 'सुरक्षा गाइड',
    navRecovery: 'मदद / 1930',
    primaryCta: 'संदेश जांचें',
    kicker: 'गोपनीयता-प्रथम जांच · कोई कच्चा संदेश सेव नहीं होता · हेल्पलाइन 1930',
    heroTitle: 'क्लिक करने या पैसे भेजने से पहले संदिग्ध संदेश, लिंक और ईमेल जांचें',
    heroSubtitle:
      'SMS, वेबसाइट लिंक, ईमेल हेडर या स्क्रीनशॉट/QR कोड अपलोड करें। AI Scam Shield जोखिम के संकेत और सुरक्षित कदम सरल भाषा में समझाता है।',
    tabText: 'संदेश / SMS',
    tabUrl: 'वेबसाइट लिंक',
    tabEmail: 'ईमेल हेडर',
    tabImage: 'स्क्रीनशॉट / QR',
    simpleModeLabel: 'सरल मोड (बड़ा परिणाम)',
    aiPhrasingLabel: 'AI सरल भाषा व्याख्या',
    textLabel: 'संदिग्ध SMS, व्हाट्सएप संदेश या ऑफर टेक्स्ट यहां पेस्ट करें',
    urlLabel: 'सुरक्षित जांच के लिए वेबसाइट लिंक पेस्ट करें (यह आपके फोन पर नहीं खुलेगा)',
    emailLabel: 'ईमेल हेडर और संदेश (From, Reply-To, Authentication-Results) पेस्ट करें',
    imageLabel: 'PNG, JPEG या WebP स्क्रीनशॉट या QR कोड अपलोड करें (अधिकतम 5 MB)',
    imageChooseBtn: 'स्क्रीनशॉट / QR चुनें',
    imageCaptionLabel: 'स्क्रीनशॉट के साथ मिला संदेश (वैकल्पिक)',
    tryExamples: 'उदाहरण आज़माएं:',
    clearBtn: 'साफ़ करें',
    analyzeBtn: 'जोखिम जांचें',
    analyzingBtn: 'जांच हो रही है...',
    simpleSafe: 'पढ़ने के लिए सुरक्षित',
    simpleVerify: 'पहले पुष्टि करें',
    simpleNotSafe: 'सुरक्षित नहीं — कार्रवाई न करें',
    simpleClickedBtn: 'मैंने पहले ही क्लिक किया या पैसे भेजे',
    simpleCall1930: 'हेल्पलाइन 1930 पर कॉल करें',
    incidentTitle: 'लिंक पर क्लिक कर दिया या पैसे भेज दिए? तुरंत ये कदम उठाएं',
    incidentHide: 'छुपाएं',
    doHeading: 'क्या करें (Do)',
    dontHeading: 'क्या न करें (Don’t)',
    reportingHeading: 'आधिकारिक शिकायत पोर्टल',
    alreadyClickedLink: 'मैंने पहले ही क्लिक किया या भुगतान किया',
  },
  ta: {
    brand: 'AI Scam Shield',
    navAnalyzer: 'சரிபார்ப்பு',
    navHowItWorks: 'செயல்பாடு',
    navSafetyGuide: 'பாதுகாப்பு',
    navRecovery: 'அவசர உதவி',
    primaryCta: 'செய்தி சரிபார்',
    kicker: 'தனியுரிமை பாதுகாப்பு · செய்திகள் சேமிக்கப்படாது · உதவி எண் 1930',
    heroTitle: 'கிளிக் செய்வதற்கு முன் சந்தேகத்திற்குரிய செய்தி, இணைப்பு மற்றும் QR-ஐ சரிபார்க்கவும்',
    heroSubtitle:
      'SMS, இணைய இணைப்பு, மின்னஞ்சல் அல்லது ஸ்கிரீன்ஷாட்/QR படத்தை இங்கே சேர்க்கவும். AI Scam Shield ஆபத்து காரணங்களை எளிய தமிழில் விளக்கும்.',
    tabText: 'செய்தி / SMS',
    tabUrl: 'இணைய இணைப்பு',
    tabEmail: 'மின்னஞ்சல்',
    tabImage: 'ஸ்கிரீன்ஷாட் / QR',
    simpleModeLabel: 'எளிய முறை (பெரிய எழுத்து)',
    aiPhrasingLabel: 'AI எளிய விளக்கம்',
    textLabel: 'சந்தேகத்திற்குரிய SMS அல்லது WhatsApp செய்தியை இங்கே ஒட்டவும்',
    urlLabel: 'பரிசோதிக்க வேண்டிய இணைய முகவரியை இங்கே ஒட்டவும் (உங்கள் சாதனத்தில் திறக்கப்படாது)',
    emailLabel: 'மின்னஞ்சல் தலைப்பு (From, Reply-To, Authentication-Results) மற்றும் உள்ளடக்கத்தை ஒட்டவும்',
    imageLabel: 'PNG, JPEG அல்லது WebP ஸ்கிரீன்ஷாட் / QR படத்தை பதிவேற்றவும் (அதிகபட்சம் 5 MB)',
    imageChooseBtn: 'படம் / QR தேர்ந்தெடு',
    imageCaptionLabel: 'படத்துடன் வந்த உரை (விருப்பமானது)',
    tryExamples: 'மாதிரிகள்:',
    clearBtn: 'அழி',
    analyzeBtn: 'ஆபத்தை ஆராய்',
    analyzingBtn: 'ஆராய்கிறது...',
    simpleSafe: 'பாதுகாப்பானது',
    simpleVerify: 'முதலில் உறுதிப்படுத்தவும்',
    simpleNotSafe: 'ஆபத்து — செயல்படாதீர்கள்',
    simpleClickedBtn: 'நான் ஏற்கனவே கிளிக் / பணம் அனுப்பிவிட்டேன்',
    simpleCall1930: '1930-க்கு அழைக்கவும்',
    incidentTitle: 'இணைப்பைத் தொட்டுவிட்டீர்களா அல்லது பணம் அனுப்பிவிட்டீர்களா? உடனே செய்ய வேண்டியவை',
    incidentHide: 'மறை',
    doHeading: 'செய்ய வேண்டியவை (Do)',
    dontHeading: 'தவிர்க்க வேண்டியவை (Don’t)',
    reportingHeading: 'அதிகாரப்பூர்வ புகார் தளங்கள்',
    alreadyClickedLink: 'நான் ஏற்கனவே கிளிக் / பணம் அனுப்பினேன்',
  },
};
