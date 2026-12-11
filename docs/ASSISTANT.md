# المساعد الأمني: التصميم والخيارات وطريقة التفعيل

## كيف يجيب
1. **استرجاع** من قاعدة المعرفة (`kb/*.md`، 14 ملفًا) ومن أدلة العنصر المختار (فحص رابط / بريد / ملف): BM25 مع وزن للعناوين، تجذيع عربي خفيف، قاموس مرادفات (عامية وإنجليزي)، وبوابة تغطية: إذا لم تُطابَق كلمات السؤال الجوهرية يقول «لا أملك معلومة موثوقة» ولا يخمّن.
2. **إجابة استرجاعية** افتراضيًا: المقاطع نفسها مرقّمة [1] [2] مع مصادرها.
3. **صياغة بنموذج لغوي (اختياري)**: Gemini إن وُجد `GEMINI_API_KEY`، وإلا Ollama المحلي إن كان يعمل. النموذج يعيد صياغة المقاطع فقط، ثم **يُتحقق آليًا** من ناتجه: يجب أن يستشهد بمقاطع موجودة، ولا يضيف أرقامًا أو دومينات أو روابط ليست فيها، وإلا يُهمَل ويُعرض الجواب الاسترجاعي. أي خطأ أو مهلة (8 ثوانٍ) = رجوع تلقائي.

## متغيرات البيئة (لا توضع في الكود ولا في GitHub)
| المتغير | الأثر |
|---|---|
| `GEMINI_API_KEY` | يفعّل Gemini (المفتاح يُرسل في الترويسة `x-goog-api-key` لا في الرابط) |
| `GEMINI_MODEL` | الافتراضي `gemini-2.5-flash`؛ غيّره إلى أي نموذج متاح لحسابك |
| `HYPER_LLM` | `auto` (افتراضي) / `gemini` / `ollama` / `off` |
| `HYPER_LLM_TIMEOUT` | مهلة الطلب بالثواني (8) |
| `HYPER_LLM_PER_USER_HOUR` / `HYPER_LLM_GLOBAL_HOUR` | سقف الاستدعاءات (30 / 300) لحماية الحصة |

على Vercel: Project → Settings → Environment Variables. بدون المفتاح يعمل المساعد في الوضع الاسترجاعي ولا يتأثر شيء.

## الخصوصية
لا يُرسل لأي مزود خارجي إلا نص السؤال والمقاطع المسترجعة، مع إخفاء عناوين البريد الإلكتروني (`a***@domain`). لا تُرسل ملفات ولا صفحات كاملة.

## مقارنة الخيارات (تقدير نوعي، لم يُجرَّب Gemini فعليًا لعدم وجود مفتاح في بيئة التطوير)
| الخيار | جودة الصياغة | التكلفة | السرعة | الأمان/الخصوصية |
|---|---|---|---|---|
| استرجاعي فقط (الحالي) | مقاطع جاهزة، أقل سلاسة | صفر | أقل من 100ms | لا يخرج شيء من الخادم |
| Gemini Flash | الأفضل في الصياغة والربط بين المقاطع | شريحة مجانية محدودة ثم مدفوع | 1–3 ث | يخرج السؤال والمقاطع (مع إخفاء البريد) |
| Ollama محلي (~3B) | متوسط، يتعثر بالعربية | صفر | بطيء على 8GB RAM | محلي بالكامل؛ لا يعمل على Vercel |

القرار: الاسترجاعي هو الأساس دائمًا، وGemini طبقة صياغة اختيارية بالمفتاح مع التحقق والرجوع التلقائي. لا يُعتمد Gemini كجودة مُثبتة قبل تجربته بمفتاح حقيقي على أسئلة المشروع.

## القياس
`python ml/eval/score_assistant.py [old|new] [assistant_eval.json|assistant_heldout.json]`
مجموعة التطوير 40 سؤالًا + 10 خارج النطاق؛ مجموعة محجوزة 15 + 6 كُتبت قبل الضبط. الأسئلة كتبها مطوّر النظام نفسه فالأرقام مؤشر داخلي لا قياس مستقل.

## Short answers (Dec 2026)
The answer is now a short lead (best 1–2 sentences of the top passage, max ~230 characters, with its source number); "why/summary" on a scanned item gives the verdict plus two evidence lines; "الفرق بين X وY" gives one line per named term; "ما هو X" puts the passage that defines X first. The full passages stay one click away ("النص الكامل للمقاطع") and in the source chips. Measured on our own eval sets (written by us; internal indicator only): median answer length 243 → 121 characters (dev) and 516 → 117 (held-out); refusal of out-of-scope questions unchanged at 100%; first-source hit among answered questions 92% (dev) / 85% (held-out).

## Gemini: what is needed
Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`, default `gemini-2.5-flash`) in the hosting environment variables — never in code or GitHub. Then, logged in as admin, open the assistant page and press "اختبار اتصال Gemini": it makes one tiny call from the server, reports HTTP status/latency and whether the answer passed the grounding validator, and never shows the key. Without a key, or if Gemini fails, the extractive answer is used (automatic fallback). This connection could NOT be tested from the development sandbox (no network path to Google, no key): only mocked tests exist.
