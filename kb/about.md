# ما هي منصة HyperPhish وماذا تفعل (About the platform)
- **ما هي المنصة؟** HyperPhish منصة لكشف التصيد الإلكتروني (phishing) وتحليل التهديدات: تفحص الروابط والصفحات والبريد والملفات ورموز QR وتعطي حكمًا واضحًا مع الأدلة والتوصية.
- **ماذا تفعل هذه المنصة؟** تحلل الرابط بنموذج تعلّم آلي، وتحلل محتوى الصفحة (النماذج وحقول كلمة المرور والسكربتات) بنموذج مستقل، وتحدد هدف الهجوم (سرقة بيانات دخول أو أموال...)، وتحلل البريد (SPF وDKIM وDMARC)، وتفحص الملفات ساكنًا دون تشغيلها، وتفك رموز QR وتفحص الروابط داخلها.
- **What does this platform do?** HyperPhish is a phishing-detection and threat-analysis platform. It scores URLs with a machine-learning model, analyses page content separately, infers the attacker's intent, checks email authentication (SPF, DKIM, DMARC), statically inspects files and decodes QR codes, then gives a verdict (safe, insufficient evidence, suspicious, dangerous) with evidence and a recommendation.
- **المساعد الأمني**: يجيب عن أسئلة التصيد ويشرح نتيجة أي فحص؛ الإجابات المستندة إلى قاعدة المعرفة تُذكر مصادرها.
- **درجة الخطورة واحتمال التصيد**: الاحتمال تقدير النموذج وحده؛ الدرجة (0–100) تعبّر عن الحكم النهائي وتقع داخل نطاقه.
