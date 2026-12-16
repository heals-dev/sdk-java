package dev.heals.internal;

import com.google.protobuf.CodedInputStream;
import com.google.protobuf.WireFormat;
import java.io.IOException;

/**
 * Reads the label of a treatment step that was not verified: its
 * treatment_id (field 1) and step_index (field 2), among the payload's first
 * 32 fields, and nothing else, never its params. A refusal still names the
 * step it refuses.
 */
public final class Label {
    private Label() {}

    /** At most this many fields are read. */
    static final int MAX_FIELDS = 32;
    /** A treatment id longer than this is cut. */
    static final int MAX_ID_BYTES = 200;

    public record Of(String treatmentId, int stepIndex) {}

    public static Of read(byte[] payload) {
        String id = "";
        int index = 0;
        try {
            CodedInputStream in = CodedInputStream.newInstance(payload);
            for (int i = 0; i < MAX_FIELDS; i++) {
                int tag = in.readTag();
                if (tag == 0) {
                    break;
                }
                int field = WireFormat.getTagFieldNumber(tag);
                int type = WireFormat.getTagWireType(tag);
                if (field == 1 && type == WireFormat.WIRETYPE_LENGTH_DELIMITED) {
                    int len = in.readRawVarint32();
                    if (len < 0 || len > payload.length) {
                        break;
                    }
                    byte[] raw = in.readRawBytes(len);
                    id = Text.cut(new String(raw, java.nio.charset.StandardCharsets.UTF_8), MAX_ID_BYTES);
                } else if (field == 2 && type == WireFormat.WIRETYPE_VARINT) {
                    index = in.readUInt32();
                } else if (!in.skipField(tag)) {
                    break;
                }
            }
        } catch (IOException | RuntimeException e) {
            // What was read so far is the label.
        }
        return new Of(id, index);
    }
}
