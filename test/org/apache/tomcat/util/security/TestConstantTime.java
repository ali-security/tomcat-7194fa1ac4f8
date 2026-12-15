/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.buf.MessageBytes;

public class TestConstantTime {

    // ---------------------------------------------------------- String, String

    @Test
    public void testStringIdentical() {
        Assert.assertTrue(ConstantTime.equals("SECRET", "SECRET", false));
    }


    @Test
    public void testStringSameReference() {
        String s = "SECRET";
        Assert.assertTrue(ConstantTime.equals(s, s, false));
    }


    @Test
    public void testStringDifferFirstCharacter() {
        Assert.assertFalse(ConstantTime.equals("xECRET", "SECRET", false));
    }


    @Test
    public void testStringDifferLastCharacter() {
        Assert.assertFalse(ConstantTime.equals("SECREx", "SECRET", false));
    }


    @Test
    public void testStringFirstLonger() {
        Assert.assertFalse(ConstantTime.equals("SECRETS", "SECRET", false));
    }


    @Test
    public void testStringSecondLonger() {
        Assert.assertFalse(ConstantTime.equals("SECRET", "SECRETS", false));
    }


    @Test
    public void testStringPrefixOnly() {
        // The first string is a strict prefix of the second
        Assert.assertFalse(ConstantTime.equals("SEC", "SECRET", false));
    }


    @Test
    public void testStringBothEmpty() {
        Assert.assertTrue(ConstantTime.equals("", "", false));
    }


    @Test
    public void testStringFirstEmpty() {
        Assert.assertFalse(ConstantTime.equals("", "SECRET", false));
    }


    @Test
    public void testStringSecondEmpty() {
        Assert.assertFalse(ConstantTime.equals("SECRET", "", false));
    }


    @Test
    public void testStringBothNull() {
        Assert.assertTrue(ConstantTime.equals(null, null, false));
    }


    @Test
    public void testStringFirstNull() {
        Assert.assertFalse(ConstantTime.equals(null, "SECRET", false));
    }


    @Test
    public void testStringSecondNull() {
        Assert.assertFalse(ConstantTime.equals("SECRET", null, false));
    }


    @Test
    public void testStringIgnoreCaseTrue() {
        Assert.assertTrue(ConstantTime.equals("SeCrEt", "sEcReT", true));
    }


    @Test
    public void testStringIgnoreCaseFalse() {
        Assert.assertFalse(ConstantTime.equals("SeCrEt", "sEcReT", false));
    }


    @Test
    public void testStringIgnoreCaseStillComparesContent() {
        Assert.assertFalse(ConstantTime.equals("SeCrEt", "sEcReX", true));
    }


    // -------------------------------------------------------- ByteChunk, String

    @Test
    public void testByteChunkIdentical() {
        Assert.assertTrue(ConstantTime.equals(newByteChunk("SECRET", 0), "SECRET"));
    }


    /*
     * The ByteChunk presented by the AJP processor is a view over the received packet buffer so it always has a
     * non-zero start offset. A comparison that ignores the offset reads the wrong bytes.
     */
    @Test
    public void testByteChunkNonZeroOffsetMatches() {
        Assert.assertTrue(ConstantTime.equals(newByteChunk("SECRET", 4), "SECRET"));
    }


    @Test
    public void testByteChunkNonZeroOffsetDoesNotMatch() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECREx", 4), "SECRET"));
    }


    @Test
    public void testByteChunkNonZeroOffsetIgnoresTrailingBytes() {
        // Buffer holds "----SECRETmore" but the chunk only covers "SECRET"
        byte[] buf = "----SECRETmore".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 4, 6);
        Assert.assertTrue(ConstantTime.equals(bc, "SECRET"));
        Assert.assertFalse(ConstantTime.equals(bc, "SECRETmore"));
    }


    @Test
    public void testByteChunkDifferFirstByte() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("xECRET", 0), "SECRET"));
    }


    @Test
    public void testByteChunkDifferLastByte() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECREx", 0), "SECRET"));
    }


    @Test
    public void testByteChunkLonger() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRETS", 3), "SECRET"));
    }


    @Test
    public void testByteChunkShorter() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SEC", 3), "SECRET"));
    }


    /*
     * Bytes with the high bit set must be treated as unsigned so that they compare equal to the equivalent ISO-8859-1
     * character. Without the masking they are sign extended and never match.
     */
    @Test
    public void testByteChunkHighBitSetMatches() {
        byte[] buf = new byte[] { 0x00, 0x00, (byte) 0xC3, (byte) 0xA9, (byte) 0xFF };
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 2, 3);
        Assert.assertTrue(ConstantTime.equals(bc, "\u00c3\u00a9\u00ff"));
    }


    @Test
    public void testByteChunkHighBitSetDoesNotMatch() {
        byte[] buf = new byte[] { 0x00, 0x00, (byte) 0xC3, (byte) 0xA9, (byte) 0xFF };
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 2, 3);
        // Same characters as the positive case except the final one is 0x00FE, not 0x00FF
        Assert.assertFalse(ConstantTime.equals(bc, new String(new char[] { 0x00C3, 0x00A9, 0x00FE })));
    }


    @Test
    public void testByteChunkEmptyAndEmptyString() {
        ByteChunk bc = new ByteChunk();
        bc.setBytes(new byte[] { 'a', 'b' }, 1, 0);
        Assert.assertTrue(ConstantTime.equals(bc, ""));
    }


    @Test
    public void testByteChunkEmptyAndNonEmptyString() {
        ByteChunk bc = new ByteChunk();
        bc.setBytes(new byte[] { 'a', 'b' }, 1, 0);
        Assert.assertFalse(ConstantTime.equals(bc, "SECRET"));
    }


    @Test
    public void testByteChunkNonEmptyAndEmptyString() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET", 0), ""));
    }


    @Test
    public void testByteChunkRecycled() {
        // A recycled ByteChunk has a zero length and (potentially) no buffer at all
        ByteChunk bc = new ByteChunk();
        bc.recycle();
        Assert.assertFalse(ConstantTime.equals(bc, "SECRET"));
        Assert.assertTrue(ConstantTime.equals(bc, ""));
    }


    @Test
    public void testByteChunkBothNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, null));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, "SECRET"));
    }


    @Test
    public void testByteChunkStringNull() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET", 0), null));
    }


    /*
     * Mirrors the AJP call site: the secret arrives as MessageBytes backed by a slice of the packet buffer.
     */
    @Test
    public void testMessageBytesViewOfPacketBuffer() {
        byte[] packet = "-----SECRET".getBytes(StandardCharsets.ISO_8859_1);
        MessageBytes mb = MessageBytes.newInstance();
        mb.setBytes(packet, 5, 6);
        Assert.assertTrue(ConstantTime.equals(mb.getByteChunk(), "SECRET"));
        Assert.assertFalse(ConstantTime.equals(mb.getByteChunk(), "WRONGS"));
        Assert.assertFalse(ConstantTime.equals(mb.getByteChunk(), "SECRETS"));

        // An absent / empty AJP secret attribute recycles the MessageBytes
        mb.recycle();
        Assert.assertFalse(ConstantTime.equals(mb.getByteChunk(), "SECRET"));
    }


    // ---------------------------------------------------------- byte[], byte[]

    @Test
    public void testByteArrayEqual() {
        Assert.assertTrue(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }));
    }


    @Test
    public void testByteArraySameReference() {
        byte[] b = new byte[] { 1, 2, 3 };
        Assert.assertTrue(ConstantTime.equals(b, b));
    }


    @Test
    public void testByteArrayDiffer() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }));
    }


    @Test
    public void testByteArrayDifferentLengths() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2 }, new byte[] { 1, 2, 3 }));
    }


    @Test
    public void testByteArrayBothEmpty() {
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
    }


    @Test
    public void testByteArrayBothNull() {
        Assert.assertTrue(ConstantTime.equals((byte[]) null, (byte[]) null));
    }


    @Test
    public void testByteArrayFirstNull() {
        Assert.assertFalse(ConstantTime.equals(null, new byte[] { 1, 2, 3 }));
    }


    @Test
    public void testByteArraySecondNull() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, null));
    }


    /**
     * Creates a ByteChunk holding the ISO-8859-1 bytes of the given value at the given start offset within a larger
     * buffer that is padded with filler bytes before and after the value.
     */
    private static ByteChunk newByteChunk(String value, int offset) {
        byte[] value8859 = value.getBytes(StandardCharsets.ISO_8859_1);
        byte[] buf = new byte[offset + value8859.length + 3];
        for (int i = 0; i < buf.length; i++) {
            buf[i] = '-';
        }
        System.arraycopy(value8859, 0, buf, offset, value8859.length);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, offset, value8859.length);
        return bc;
    }
}
