package dev.heals.internal;

import com.google.protobuf.ListValue;
import com.google.protobuf.NullValue;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Converts between protobuf Structs and plain Java values. Treatment params
 * arrive as JSON: string keys, strings, booleans, numbers as Double, null,
 * List and Map. Signal data goes out cleaned (see {@link Cleaner}).
 */
public final class Structs {
    private Structs() {}

    /** Params from the healer, read only. */
    public static Map<String, Object> toMap(Struct s) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (Map.Entry<String, Value> e : s.getFieldsMap().entrySet()) {
            m.put(e.getKey(), toJava(e.getValue()));
        }
        return Collections.unmodifiableMap(m);
    }

    static Object toJava(Value v) {
        return switch (v.getKindCase()) {
            case NULL_VALUE, KIND_NOT_SET -> null;
            case NUMBER_VALUE -> v.getNumberValue();
            case STRING_VALUE -> v.getStringValue();
            case BOOL_VALUE -> v.getBoolValue();
            case STRUCT_VALUE -> toMap(v.getStructValue());
            case LIST_VALUE -> {
                List<Object> l = new ArrayList<>();
                for (Value e : v.getListValue().getValuesList()) {
                    l.add(toJava(e));
                }
                yield Collections.unmodifiableList(l);
            }
        };
    }

    /** Thrown when signal data can't be sent: too deep, too large, or of a type JSON can't hold. */
    public static final class DataException extends Exception {
        private static final long serialVersionUID = 1L;
        final boolean tooLarge;

        DataException(String msg, boolean tooLarge) {
            super(msg);
            this.tooLarge = tooLarge;
        }

        public boolean tooLarge() {
            return tooLarge;
        }
    }

    /**
     * Cleans signal data within a budget of encoded bytes: it counts a lower
     * bound of the encoded size (at least 2 bytes for every value, every key
     * and string its length, a byte[] the length of its base64) and stops once
     * that passes the budget, each container's share spent before it is
     * copied, so data far too large costs little to drop. Every key and string
     * is made valid (see {@link Text#valid}); a number that is not finite goes
     * as the string protobuf's JSON gives it ("NaN", "Infinity",
     * "-Infinity"); data nested deeper than maxDepth is an error.
     */
    public static final class Cleaner {
        private long left;
        private final int maxDepth;

        public Cleaner(long budget, int maxDepth) {
            this.left = budget;
            this.maxDepth = maxDepth;
        }

        public void spend(long n) throws DataException {
            left -= n;
            if (left < 0) {
                throw new DataException("signal data too large", true);
            }
        }

        public Struct struct(Map<?, ?> m, int level) throws DataException {
            if (level > maxDepth) {
                throw new DataException("signal data nested deeper than " + maxDepth + " levels", false);
            }
            spend(2L * m.size());
            Struct.Builder b = Struct.newBuilder();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!(e.getKey() instanceof String k)) {
                    throw new DataException("signal data keys must be strings", false);
                }
                spend(k.length());
                b.putFields(Text.valid(k), value(e.getValue(), level));
            }
            return b.build();
        }

        Value value(Object v, int level) throws DataException {
            Value.Builder b = Value.newBuilder();
            if (v == null) {
                return b.setNullValue(NullValue.NULL_VALUE).build();
            }
            if (v instanceof String s) {
                spend(s.length());
                return b.setStringValue(Text.valid(s)).build();
            }
            if (v instanceof Boolean bo) {
                return b.setBoolValue(bo).build();
            }
            if (v instanceof Number n) {
                double d = n.doubleValue();
                if (Double.isNaN(d)) {
                    return b.setStringValue("NaN").build();
                }
                if (Double.isInfinite(d)) {
                    return b.setStringValue(d > 0 ? "Infinity" : "-Infinity").build();
                }
                return b.setNumberValue(d).build();
            }
            if (v instanceof byte[] raw) {
                spend(((raw.length + 2L) / 3) * 4);
                return b.setStringValue(Base64.getEncoder().encodeToString(raw)).build();
            }
            if (v instanceof Map<?, ?> m) {
                return b.setStructValue(struct(m, level + 1)).build();
            }
            if (v instanceof List<?> l) {
                if (level + 1 > maxDepth) {
                    throw new DataException("signal data nested deeper than " + maxDepth + " levels", false);
                }
                spend(2L * l.size());
                ListValue.Builder lb = ListValue.newBuilder();
                for (Object e : l) {
                    lb.addValues(value(e, level + 1));
                }
                return b.setListValue(lb).build();
            }
            throw new DataException("signal data can't hold a " + v.getClass().getName(), false);
        }
    }
}
