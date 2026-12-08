"""Generate the one-page operator worksheet. Supply two CJK TrueType fonts."""
import argparse
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas


ROWS = [
    ("01  菜单", "进入 BIOS 高级模式，打开 Security。", "记录 Ai Tweaker Password 和 Clear Ai Tweaker Password 是否都出现。"),
    ("02  初始状态", "在有权操作的测试板登记临时口令 A，或确认已知口令 A。", "完整退出 BIOS 后重进，进入 Ai Tweaker，确认需要 A 才能进入。"),
    ("03  拒绝与取消", "分别用错误旧口令尝试改密和清除。再用 A 进入两项，各按 Esc 取消。", "每次完整退出重进后用 A 验证，应仍可解锁。若提示限时，按提示等待。"),
    ("04  授权改密", "在 Security 选 Ai Tweaker Password，输入 A，再输入 B 两次。", "记录是否出现 Done。返回上一页，再进 Security，记录两项菜单的显示。"),
    ("05  F10 保存", "按 F10，记录对话框提示，确认保存并等待重启完成。", "重进 BIOS 和 Ai Tweaker，先试 A 应拒绝，再试 B 应通过。"),
    ("06  断电冷启动", "正常关机，断开全部交流供电，待待机灯熄灭，再上电进 BIOS。", "新会话先试 A 应拒绝，再试 B 应通过。记下重进时是否重新询问。"),
    ("07  授权清除", "选 Clear Ai Tweaker Password，输入 B，先取消，重进后确认 B 仍有效。", "再用 B 操作，按 Y 确认清除，记录 Done。退出该页后重进，再按 F10 确认。"),
    ("08  清除后重进", "等重启完成，再正常关机、切断交流供电、重新上电进 BIOS。", "Ai Tweaker 应直接进入。登记 C，完整退出重进，验证 B 被拒绝、C 通过。"),
    ("09  保存异常", "仅在观察到异常时填写。注明错误出现在密码动作内，还是 F10 确认后。", "完整退出重进，分别试原口令和拟设口令，记录结果。勿用断电制造写入失败。"),
]


def generate(out, regular, bold):
    pdfmetrics.registerFont(TTFont('FormText', str(regular)))
    pdfmetrics.registerFont(TTFont('FormBold', str(bold)))
    c = Canvas(str(out), pagesize=A4, invariant=1, pageCompression=1)
    c.setTitle('ASUS Pro WS W790E-SAGE SE 1904 NATIVE12 实板验收表')
    c.setAuthor('BIOS-Accommodatum')
    width, height = A4
    left, right = 31, width-31
    ink = HexColor('#17272b')
    muted = HexColor('#40595f')
    rule = HexColor('#aebcbe')

    def write(x, top, text, size=10, font='FormText', color=ink):
        c.setFont(font, size)
        c.setFillColor(color)
        assert x + pdfmetrics.stringWidth(text, font, size) <= right + 0.1, text
        c.drawString(x, height-top, text)

    def line(x, y, x2, y2):
        c.setStrokeColor(rule)
        c.setLineWidth(.55)
        c.line(x, height-y, x2, height-y2)

    write(left, 38, 'ASUS Pro WS W790E-SAGE SE     /     BIOS 1904 NATIVE12', 12, 'FormBold', muted)
    write(left, 74, 'Ai Tweaker 独立密码实板验收表', 23, 'FormBold')
    write(left, 101, '日期  ___________________       操作人  ___________________       记录编号  ___________________', 10)
    write(left, 123, '审查镜像 SHA-256', 9, 'FormBold')
    write(left+91, 123, 'b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02', 9, 'Courier')
    write(left, 145, '准备三个不同的临时口令 A、B、C，各用 8–128 个可打印 ASCII 字符。记录结果时只写代号。', 10)
    write(left, 161, '保留平台 Administrator / User Password。表内“完整退出重进”指结束整个 BIOS 会话后重新进入。', 9.6)
    line(left, 175, right, 175)
    write(left, 194, '步骤及预期观察', 11, 'FormBold')
    write(right-99, 194, '通过　失败　未测', 10, 'FormBold')
    top = 206
    for label, action, observation in ROWS:
        line(left, top, right, top)
        write(left, top+15, label, 10.5, 'FormBold')
        for xx in (right-94, right-64, right-34):
            c.setStrokeColor(muted)
            c.rect(xx, height-top-16, 8, 8, stroke=1, fill=0)
        write(left+8, top+32, action, 10.7)
        write(left+8, top+47, observation, 10.7)
        top += 58
    line(left, top, right, top)
    write(left, top+21, '异常提示 / 发生步骤 / 实际通过的口令代号', 10, 'FormBold')
    line(left, top+44, right, top+44)
    line(left, top+69, right, top+69)
    write(left, 823, '凭据在密码动作返回成功前写入。若随后 F10 报错，请单独记录断电后哪一组凭据有效。', 9, color=muted)
    c.showPage()
    c.save()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--regular', type=Path, default=Path('C:/Windows/Fonts/Deng.ttf'))
    parser.add_argument('--bold', type=Path, default=Path('C:/Windows/Fonts/Dengb.ttf'))
    args = parser.parse_args()
    generate(args.out, args.regular, args.bold)
