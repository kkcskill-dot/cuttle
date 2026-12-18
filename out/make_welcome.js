// 환영 이미지 생성 스크립트
// 사용: node make_welcome.js [이름] [직함] [출력파일]
// 예:   node make_welcome.js 문성호 "전 서울시의원님" welcome.png
// 필요: playwright (require('playwright')) 와 한글 글꼴
const { chromium } = require('playwright');

const name = process.argv[2] || '문성호';
const title = process.argv[3] || '전 서울시의원님';
const outFile = process.argv[4] || 'welcome.png';

const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const html = `<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><style>
*{margin:0;box-sizing:border-box}
body{width:1080px;height:1080px;position:relative;overflow:hidden;color:#fff;
  font-family:"Noto Sans CJK KR","Noto Sans KR","Apple SD Gothic Neo","Malgun Gothic","WenQuanYi Zen Hei",sans-serif;
  background:linear-gradient(160deg,#143a66 0%,#0b1f38 100%)}
.center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
h1{font-size:128px;font-weight:700;line-height:1.2}
h1 span{color:#f2b705}
.line{width:520px;height:10px;background:#f2b705;border-radius:5px;margin:56px 0 60px}
.name{font-size:84px;font-weight:700}
.name small{font-size:48px;font-weight:400;margin-left:14px;opacity:.9}
.sub{margin-top:48px;font-size:38px;opacity:.85}
</style></head><body><div class="center">
<h1>환영합니다<span>!</span></h1>
<div class="line"></div>
<div class="name">${esc(name)}<small>${esc(title)}</small></div>
<div class="sub">따뜻한 마음으로 환영합니다</div>
</div></body></html>`;

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1080, height: 1080 }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.screenshot({ path: outFile });
  await browser.close();
  console.log('saved', outFile);
})();
