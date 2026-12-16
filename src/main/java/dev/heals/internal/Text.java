package dev.heals.internal;

import java.nio.charset.StandardCharsets;

/** Text going out: made valid, cut on a character boundary, quoted for logs. */
public final class Text {
    private Text() {}

    /**
     * s with every unpaired surrogate (what is not valid UTF-8 once encoded)
     * and NUL replaced by U+FFFD: one bad string can't stop a batch, and a
     * store may refuse NUL.
     */
    public static String valid(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean bad;
            if (Character.isHighSurrogate(c)) {
                bad = i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1));
                if (!bad) {
                    if (b != null) {
                        b.append(c).append(s.charAt(i + 1));
                    }
                    i++;
                    continue;
                }
            } else {
                bad = Character.isLowSurrogate(c) || c == 0;
            }
            if (bad && b == null) {
                b = new StringBuilder(s.length());
                b.append(s, 0, i);
            }
            if (b != null) {
                b.append(bad ? '�' : c);
            }
        }
        return b == null ? s : b.toString();
    }

    /** s made valid and at most n bytes of UTF-8, cut on a character boundary. */
    public static String cut(String s, int n) {
        s = valid(s);
        if (s.length() * 3 <= n) {
            return s;
        }
        int bytes = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            int len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
            if (bytes + len > n) {
                return s.substring(0, i);
            }
            bytes += len;
            i += Character.charCount(cp);
        }
        return s;
    }

    /** UTF-8 length of s. */
    public static int utf8Length(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    /** A string from the healer, for a log line: quoted, cut to 200 bytes. */
    public static String log(String s) {
        String c = cut(s, 200);
        StringBuilder b = new StringBuilder("\"");
        for (char ch : c.toCharArray()) {
            if (ch == '"' || ch == '\\') {
                b.append('\\').append(ch);
            } else if (ch < 0x20 || ch == 0x7f) {
                b.append(String.format("\\u%04x", (int) ch));
            } else {
                b.append(ch);
            }
        }
        return b.append('"').toString();
    }

    /** A throwable's text for a result or log line: its class and message, cut to 200 bytes. */
    public static String error(Throwable t) {
        String msg;
        try {
            msg = t.getMessage();
        } catch (RuntimeException e) {
            msg = "(message failed)";
        }
        String name = t.getClass().getSimpleName();
        return cut(msg == null || msg.isEmpty() ? name : msg, 200);
    }
}
