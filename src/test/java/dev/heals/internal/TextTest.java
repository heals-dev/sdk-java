package dev.heals.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.protobuf.ByteString;
import dev.heals.internal.v1.TreatmentStep;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TextTest {
    @Test
    void validReplacesUnpairedSurrogatesAndNul() {
        assertEquals("ok", Text.valid("ok"));
        assertEquals("a�b", Text.valid("a\uDC00b"));
        assertEquals("�", Text.valid("\uD800"));
        assertEquals("😀", Text.valid("😀"));
        assertEquals("x�y", Text.valid("x\u0000y"));
    }

    @Test
    void cutKeepsWholeCharacters() {
        assertEquals("ab", Text.cut("abc", 2));
        assertEquals("a", Text.cut("aé", 2)); // é is 2 bytes
        assertEquals("", Text.cut("😀", 3));
        assertEquals("😀", Text.cut("😀", 4));
    }

    @Test
    void logQuotesAndBounds() {
        assertEquals("\"a\\\"b\\u000a\"", Text.log("a\"b\n"));
        assertEquals(202, Text.log("x".repeat(500)).length());
    }

    @Test
    void labelReadsOnlyTheIdAndIndex() {
        TreatmentStep s = TreatmentStep.newBuilder().setTreatmentId("tr-9").setStepIndex(1003).setPatient("p")
                .setNonce(ByteString.copyFrom(new byte[16])).build();
        assertEquals(new Label.Of("tr-9", 1003), Label.read(s.toByteArray()));
        assertEquals(new Label.Of("", 0), Label.read(new byte[] {(byte) 0xff, (byte) 0xff}));
        byte[] cut = s.toByteArray();
        assertEquals("tr-9", Label.read(java.util.Arrays.copyOf(cut, 6)).treatmentId());
    }

    @Test
    void json() {
        assertEquals(Map.of("a", List.of(1.0, "x", true), "b", Map.of()), Json.parse(" {\"a\":[1,\"x\",true],\"b\":{}} "));
        assertEquals("é\n", Json.parse("\"\\u00e9\\n\""));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1,}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[1] x"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[".repeat(100) + "]".repeat(100)));
    }

    @Test
    void labelReadsAtMost32Fields() {
        com.google.protobuf.ByteString.Output out = com.google.protobuf.ByteString.newOutput();
        try {
            com.google.protobuf.CodedOutputStream c = com.google.protobuf.CodedOutputStream.newInstance(out);
            for (int i = 0; i < Label.MAX_FIELDS; i++) {
                c.writeUInt32(15, 1); // an unknown field
            }
            c.writeString(1, "late-id");
            c.flush();
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        assertEquals("", Label.read(out.toByteString().toByteArray()).treatmentId(), "a 33rd field is not read");
    }
}
