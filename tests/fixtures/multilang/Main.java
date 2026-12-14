import java.sql.*; import java.security.*; import java.io.*;
public class Main { void f(Statement s, String id, InputStream in) throws Exception {
  s.executeQuery("SELECT * FROM t WHERE id=" + id);
  MessageDigest.getInstance("MD5");
  Runtime.getRuntime().exec(id);
  new ObjectInputStream(in);
}}
