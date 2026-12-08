"""Build the 0603 owner's single change action into its stock HII package list."""
import struct

from check_hii import added_strings, stock


LABEL = "Ai Tweaker Password"
HELP = {
    "en-US": "Change the existing Ai Tweaker password.",
    "fr-FR": "Modifier le mot de passe Ai Tweaker actuel.",
    "zh-cht": "變更現有的 Ai Tweaker 密碼。",
    "zh-chs": "修改已设置的 Ai Tweaker 密码。",
    "ja-JP": "設定済みの Ai Tweaker パスワードを変更します。",
    "de-DE": "Das bestehende Ai Tweaker-Passwort ändern.",
    "es-ES": "Cambiar la contraseña actual de Ai Tweaker.",
    "ru-RU": "Изменить текущий пароль Ai Tweaker.",
    "ko-KR": "기존 Ai Tweaker 암호를 변경합니다.",
}
TOKENS = (0x140f, 0x1410)
ACTION = struct.pack("<BBHHHHHBH", 0x0c, 15, *TOKENS, 0xffd0, 0, 0xffff, 4, 0)
ADMIN_SCOPE = bytes.fromhex("1982 1206a6060100 08914b004c00170013f028000003001400 2902 2902")


def sized(data):
    return len(data).to_bytes(3, "little") + data[3:]


def add_action(forms):
    stock.require(stock.sha(forms) == stock.FORMS_SHA and forms.count(ADMIN_SCOPE) == 1,
                  "Expected the unique stock administrator control and SystemAccess gray-out")
    end = forms.index(ADMIN_SCOPE) + len(ADMIN_SCOPE) - 2
    changed = sized(forms[:end] + ACTION + forms[end:])
    # Independently walk the result and locate our question within its enclosing scopes.
    stack, offset, matches = [], 4, []
    while offset < len(changed):
        opcode, flags = changed[offset:offset + 2]
        size = flags & 127
        stock.require(2 <= size <= len(changed) - offset, "Bad IFR length")
        item = changed[offset:offset + size]
        if opcode == 0x0c and stock.u16(item, 6) == 0xffd0:
            forms_in_scope = [stock.u16(value, 2) for value in stack if value[0] == 1]
            stock.require(forms_in_scope == [0x271d] and stack[-1] == b"\x19\x82" and item == ACTION,
                          "Change action is outside the Security administrator scope")
            matches.append(offset)
        if flags & 128:
            stack.append(item)
        if opcode == 0x29:
            stack.pop()
        offset += size
    stock.require(matches == [end] and not stack and
                  sized(changed[:end] + changed[end + len(ACTION):]) == forms,
                  "An original form opcode changed")
    return changed


def build_package(original):
    stock.require(stock.sha(original) == stock.PACKAGE_SHA, "Expected the 0603 stock package list")
    parts, languages = [], []
    for part in stock.packages(original):
        if part[3] == 2:
            part = add_action(part)
        elif part[3] == 4:
            language = part[46:part.index(0, 46)].decode("ascii")
            if language != "x-UEFI-AMI":
                texts = [LABEL, HELP[language]]
                extra = b"".join(b"\x14" + (s + "\0").encode("utf-16-le") for s in texts)
                stock.require(part[-1:] == b"\0", "Missing string package terminator")
                part = sized(part[:-1] + extra + b"\0")
                stock.require(added_strings(part, TOKENS) == texts, "New token readback failed")
                languages.append(language)
        parts.append(part)
    stock.require(len(parts) == 12 and set(languages) == set(HELP), "Unexpected stock HII layout")
    size = 20 + sum(map(len, parts))
    result = original[:16] + struct.pack("<I", size) + b"".join(parts)
    return result, {"form": "0x271d", "action": "0xffd0", "callback_flag": 4,
                    "scope": "original Administrator Password GRAY_OUT_IF SystemAccess == 1",
                    "stock_forms_recovered_after_removing_one_action": True,
                    "display_language_readbacks": languages, "keyword_package_unchanged": True,
                    "stock_package_sha256": stock.sha(original), "hii_bytes": size,
                    "hii_sha256": stock.sha(result), "forms_sha256": stock.sha(parts[0])}
