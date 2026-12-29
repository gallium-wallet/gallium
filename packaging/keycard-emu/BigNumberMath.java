package im.status.keycard.math;

import java.math.BigInteger;

/**
 * The applet's modular arithmetic for the simulator only. The card's own
 * library multiplies by squaring with RSA and the exponent 2, which the
 * simulator refuses. Each result goes where the first number was.
 */
public class BigNumberMath {
  private static BigInteger get(byte[] b, short off, short len) {
    byte[] out = new byte[len];
    System.arraycopy(b, off, out, 0, len);
    return new BigInteger(1, out);
  }

  private static void put(BigInteger v, byte[] b, short off, short len) {
    byte[] in = v.toByteArray();
    for (int i = 0; i < len; i++) {
      int from = in.length - len + i;
      b[off + i] = from < 0 ? 0 : in[from];
    }
  }

  public void modAdd(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] m, short mOff, short mLen) {
    put(get(a, aOff, aLen).add(get(b, bOff, bLen)).mod(get(m, mOff, mLen)), a, aOff, aLen);
  }

  public void modSub(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] m, short mOff, short mLen) {
    put(get(a, aOff, aLen).subtract(get(b, bOff, bLen)).mod(get(m, mOff, mLen)), a, aOff, aLen);
  }

  public void modMul(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] m, short mOff, short mLen) {
    put(get(a, aOff, aLen).multiply(get(b, bOff, bLen)).mod(get(m, mOff, mLen)), a, aOff, aLen);
  }

  public void modRed(byte[] a, short aOff, short aLen, byte[] m, short mOff, short mLen) {
    put(get(a, aOff, aLen).mod(get(m, mOff, mLen)), a, aOff, aLen);
  }
}
