package im.status.keycard;

import com.licel.jcardsim.base.Simulator;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import javacard.framework.AID;
import javacard.framework.Applet;

/**
 * One new Keycard behind a Unix socket: its applet and the one that holds
 * its certificate, as they leave the factory but for the certificate.
 * Each connection is the card laid on a reader. A command and its answer
 * are sent alike: a length of two bytes, then the APDU.
 */
public class Bridge {
  private static byte[] hex(String s) {
    byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }

  private static void install(Simulator card, Class<? extends Applet> applet, String aid) {
    byte[] of = hex(aid);
    byte[] instance = hex(aid + "01");
    byte[] parameters = new byte[instance.length + 1];
    parameters[0] = (byte) instance.length;
    System.arraycopy(instance, 0, parameters, 1, instance.length);
    card.installApplet(new AID(of, (short) 0, (byte) of.length), applet, parameters, (short) 0, (byte) parameters.length);
  }

  public static void main(String[] args) throws Exception {
    Simulator card = new Simulator();
    install(card, KeycardApplet.class, "A000000804000101");
    install(card, IdentApplet.class, "A000000804000104");

    Path path = Path.of(args[0]);
    Files.deleteIfExists(path);
    ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
    server.bind(UnixDomainSocketAddress.of(path));
    System.out.println("ready");

    while (true) {
      SocketChannel reader = server.accept();
      card.reset();
      DataInputStream in = new DataInputStream(Channels.newInputStream(reader));
      DataOutputStream out = new DataOutputStream(Channels.newOutputStream(reader));
      try {
        while (true) {
          byte[] command = new byte[in.readUnsignedShort()];
          in.readFully(command);
          byte[] answer = card.transmitCommand(command);
          byte[] framed = new byte[answer.length + 2];
          framed[0] = (byte) (answer.length >> 8);
          framed[1] = (byte) answer.length;
          System.arraycopy(answer, 0, framed, 2, answer.length);
          out.write(framed);
          out.flush();
        }
      } catch (EOFException takenOff) {
        reader.close();
      }
    }
  }
}
