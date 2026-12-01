# Wasl VPN (وصل VPN)

تطبيق iOS لعميل **SSTP VPN** مكتوب بـ SwiftUI، ومعه امتداد Packet Tunnel (Network Extension) يطبّق بروتوكول SSTP كاملًا بلغة Swift:

- **TLS 1.2+** عبر Network.framework، مع خيار التحقق من الشهادة وخيار Hostname (SNI)
- **مصافحة HTTP** باستخدام `SSTP_DUPLEX_POST` ورسائل تحكم SSTP (Call Connect / Echo / Disconnect)
- **SSTP Crypto Binding** (SHA-256 / HMAC-SHA256)
- **PPP**: بروتوكول LCP، والمصادقة **MS-CHAPv2** مع التحقق المتبادل (أو PAP اختياريًا)، وIPCP لاستلام عنوان IP وخوادم DNS
- عدة ملفات اتصال، ومفتاح تشغيل وإيقاف، وعدّاد لمدة الاتصال، وواجهة بالعربية والإنجليزية

## المتطلبات
- جهاز **Mac** عليه **Xcode 15** أو أحدث
- **حساب Apple Developer مدفوع**، لأن الحساب المجاني لا يدعم صلاحية Network Extension
- **iPhone حقيقي**، لأن شبكات VPN لا تعمل في Simulator
- أداة **XcodeGen**: `brew install xcodegen`

## خطوات البناء
1. في `project.yml` عدّل القيمتين:
   - `BASE_BUNDLE_ID`: معرّف فريد، مثل `com.yourname.waslvpn`
   - `DEVELOPMENT_TEAM`: معرّف فريقك (Team ID)
2. ولّد مشروع Xcode:
   ```bash
   xcodegen generate
   open WaslVPN.xcodeproj
   ```
3. افتح Signing & Capabilities وتأكد أن Xcode أنشأ الصلاحيات التالية للهدفين (WaslVPN وWaslTunnel):
   **Network Extensions (Packet Tunnel)**، و**App Groups** (`group.<BASE_BUNDLE_ID>`)، و**Keychain Sharing**
4. اختر جهاز iPhone واضغط Run.

> يحتوي `.github/workflows/build.yml` على بناء تلقائي غير موقّع على GitHub Actions. ارفع المشروع إلى مستودع على GitHub وسيُختبر أن الكود يُبنى بلا أخطاء.

## بنية المشروع
| المسار | المحتوى |
|---|---|
| `App/` | واجهة التطبيق (SwiftUI) و`VPNStore` لإدارة إعدادات VPN |
| `Tunnel/PacketTunnelProvider.swift` | امتداد النفق |
| `Tunnel/SSTPClient.swift` | اتصال TLS، ومصافحة HTTP، ورسائل SSTP، وCrypto Binding |
| `Tunnel/PPPSession.swift` | بروتوكولات LCP وPAP وMS-CHAPv2 وIPCP |
| `Tunnel/Crypto.swift` | MD4 وDES وSHA وHMAC واشتقاق مفاتيح MS-CHAPv2/MPPE |
| `Shared/` | نموذج الملف (Profile) وتخزين كلمة المرور في Keychain |

## قيود حالية
- يمر عبر النفق **IPv4 فقط**، ولا يوجد دعم لـ IPv6.
- المصادقة المدعومة: MS-CHAPv2 وPAP فقط، ولا يوجد دعم لـ EAP.
- يتطلب Crypto Binding بخوارزمية SHA-256، وتدعمها خوادم Windows RRAS وSoftEther وaccel-ppp الحديثة.
