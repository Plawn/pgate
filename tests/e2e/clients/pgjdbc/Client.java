// pgjdbc (its own protocol implementation, in Java).
import java.io.Reader;
import java.io.Writer;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;
import java.util.concurrent.Callable;
import org.postgresql.PGConnection;
import org.postgresql.PGNotification;
import org.postgresql.copy.CopyManager;

public class Client {
    static final String T = System.getenv("E2E_PREFIX");
    static final int ROWS = Integer.parseInt(System.getenv().getOrDefault("E2E_COPY_ROWS", "200000"));
    static final String PAD = "0".repeat(64);

    static Connection connect(String... extra) throws SQLException {
        var env = System.getenv();
        var props = new Properties();
        props.setProperty("user", env.get("PGUSER"));
        if ("disable".equals(env.get("PGSSLMODE"))) {
            props.setProperty("sslmode", "disable");
            props.setProperty("password", env.get("PGPASSWORD"));
        } else {
            props.setProperty("sslmode", "verify-full");
            props.setProperty("sslrootcert", env.get("PGSSLROOTCERT"));
            props.setProperty("sslcert", env.get("PGSSLCERT"));
            // PKCS#8 in DER: pgjdbc does not read the PEM file libpq uses.
            props.setProperty("sslkey", env.get("E2E_SSLKEY_DER"));
        }
        for (int i = 0; i < extra.length; i += 2) props.setProperty(extra[i], extra[i + 1]);
        var url = "jdbc:postgresql://" + env.get("PGHOST") + ":" + env.get("PGPORT") + "/" + env.get("PGDATABASE");
        return DriverManager.getConnection(url, props);
    }

    static void check(boolean condition, String message) {
        if (!condition) throw new IllegalStateException(message);
    }

    static String simple() throws Exception {
        try (var conn = connect("preferQueryMode", "simple"); var st = conn.createStatement()) {
            ResultSet rs = st.executeQuery("select 1+1");
            rs.next();
            check(rs.getInt(1) == 2, "got " + rs.getInt(1));
        }
        return "";
    }

    static String prepared() throws Exception {
        // prepareThreshold 1: a named server-side statement from the first use.
        try (var conn = connect("prepareThreshold", "1");
                PreparedStatement ps = conn.prepareStatement("select ?::int + ?::int")) {
            for (int a = 0; a < 4; a++) {
                ps.setInt(1, a);
                ps.setInt(2, 40);
                ResultSet rs = ps.executeQuery();
                rs.next();
                check(rs.getInt(1) == a + 40, "got " + rs.getInt(1));
            }
        }
        return "";
    }

    static String transaction() throws Exception {
        try (var conn = connect(); Statement st = conn.createStatement()) {
            st.execute("drop table if exists " + T + "_tx");
            st.execute("create table " + T + "_tx (id int primary key, v text)");
            conn.setAutoCommit(false);
            st.execute("insert into " + T + "_tx values (1, 'lost')");
            conn.rollback();
            try (PreparedStatement ps = conn.prepareStatement("insert into " + T + "_tx values (?, ?)")) {
                ps.setInt(1, 2);
                ps.setString(2, "kept");
                ps.executeUpdate();
            }
            conn.commit();
            ResultSet rs = st.executeQuery("select string_agg(v, ',') from " + T + "_tx");
            rs.next();
            check("kept".equals(rs.getString(1)), "got " + rs.getString(1));
            conn.commit();
        }
        return "";
    }

    static String copy() throws Exception {
        try (var conn = connect(); Statement st = conn.createStatement()) {
            st.execute("drop table if exists " + T + "_copy");
            st.execute("create table " + T + "_copy (id int, payload text)");
            CopyManager copy = conn.unwrap(PGConnection.class).getCopyAPI();
            Reader lines = new Reader() {
                int row = 0;
                String pending = "";

                @Override
                public int read(char[] buffer, int offset, int length) {
                    if (pending.isEmpty()) {
                        if (row == ROWS) return -1;
                        pending = row++ + "\t" + PAD + "\n";
                    }
                    int n = Math.min(length, pending.length());
                    pending.getChars(0, n, buffer, offset);
                    pending = pending.substring(n);
                    return n;
                }

                @Override
                public void close() {}
            };
            long sent = copy.copyIn("copy " + T + "_copy from stdin", lines);
            check(sent == ROWS, sent + " rows sent");
            long[] back = {0};
            Writer counter = new Writer() {
                @Override
                public void write(char[] buffer, int offset, int length) {
                    for (int i = offset; i < offset + length; i++) if (buffer[i] == '\n') back[0]++;
                }

                @Override
                public void flush() {}

                @Override
                public void close() {}
            };
            copy.copyOut("copy " + T + "_copy to stdout", counter);
            check(back[0] == ROWS, back[0] + " rows back");
        }
        return ROWS + " rows each way";
    }

    static String notifications() throws Exception {
        try (var listener = connect(); var sender = connect()) {
            try (Statement st = listener.createStatement()) {
                st.execute("listen " + T + "_ch");
            }
            try (Statement st = sender.createStatement()) {
                st.execute("notify " + T + "_ch, 'hello'");
            }
            PGNotification[] got = listener.unwrap(PGConnection.class).getNotifications(10000);
            check(got != null && got.length == 1, "no notification in 10 s");
            check("hello".equals(got[0].getParameter()), "got " + got[0].getParameter());
        }
        return "";
    }

    static String cancel() throws Exception {
        try (var conn = connect(); Statement st = conn.createStatement()) {
            var canceller = new Thread(() -> {
                try {
                    Thread.sleep(1000);
                    st.cancel();
                } catch (Exception error) {
                    System.out.println("cancel: " + error);
                }
            });
            canceller.start();
            long started = System.nanoTime();
            try {
                st.execute("select pg_sleep(30)");
            } catch (SQLException error) {
                check("57014".equals(error.getSQLState()), error.getSQLState() + " " + error.getMessage());
                check(System.nanoTime() - started < 15_000_000_000L, "cancelled too late");
                return "";
            } finally {
                canceller.join();
            }
            throw new IllegalStateException("the query was not cancelled");
        }
    }

    static void scenario(String name, Callable<String> run) {
        String status = "ok";
        String detail;
        try {
            detail = run.call();
        } catch (Exception error) {
            status = "fail";
            detail = error.getClass().getSimpleName() + ": " + error.getMessage();
        }
        System.out.println("RESULT " + name + " " + status + " " + detail.replaceAll("\\s+", " "));
    }

    public static void main(String[] args) {
        scenario("simple", Client::simple);
        scenario("prepared", Client::prepared);
        scenario("transaction", Client::transaction);
        scenario("copy", Client::copy);
        scenario("notify", Client::notifications);
        scenario("cancel", Client::cancel);
    }
}
