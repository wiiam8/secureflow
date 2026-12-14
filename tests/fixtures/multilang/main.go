package main
import ("crypto/md5"; "crypto/tls"; "fmt"; "os/exec"; "database/sql")
func f(db *sql.DB, x string) {
  exec.Command("sh", "-c", x)
  _ = &tls.Config{InsecureSkipVerify: true}
  md5.New()
  db.Query(fmt.Sprintf("select * from t where a='%s'", x))
}
