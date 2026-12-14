using System.Diagnostics; using System.Security.Cryptography;
class P { static void Main(string[] a) { var b = new BinaryFormatter(); MD5.Create(); Process.Start(a[0]); } }
