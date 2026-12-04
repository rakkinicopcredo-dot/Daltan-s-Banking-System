import java.awt.*;
import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.DecimalFormat;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.swing.*;
import javax.swing.border.EmptyBorder;

public class DaltansBanking extends JFrame {

    // ===================== ACCOUNT MODEL =====================
    static class Account {
        static final int MAX_ATTEMPTS = 3;

        final String number;
        final String name;
        private final byte[] salt;
        private final byte[] pinHash;
        private BigDecimal balance = BigDecimal.ZERO;   // new accounts start at 0
        private int failedAttempts = 0;

        Account(String number, String name, String pin, byte[] salt) {
            this.number = number;
            this.name = name;
            this.salt = salt;
            this.pinHash = hash(pin, salt);
        }

        boolean isLocked() { return failedAttempts >= MAX_ATTEMPTS; }

        int attemptsLeft() { return MAX_ATTEMPTS - failedAttempts; }

        boolean verifyPin(String pin) {
            if (isLocked()) return false;
            if (MessageDigest.isEqual(pinHash, hash(pin, salt))) {
                failedAttempts = 0;
                return true;
            }
            failedAttempts++;
            return false;
        }

        BigDecimal getBalance() { return balance; }

        void deposit(BigDecimal amount) {
            requirePositive(amount);
            balance = balance.add(amount);
        }

        void withdraw(BigDecimal amount) {
            requirePositive(amount);
            if (amount.compareTo(balance) > 0)
                throw new IllegalArgumentException("Insufficient balance.");
            balance = balance.subtract(amount);
        }

        private static void requirePositive(BigDecimal amount) {
            if (amount.signum() <= 0)
                throw new IllegalArgumentException("Amount must be greater than 0.");
        }

        private static byte[] hash(String pin, byte[] salt) {
            try {
                PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, 65536, 256);
                return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(spec).getEncoded();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("PIN hashing is unavailable", e);
            }
        }
    }

    // ===================== BANK (ACCOUNT STORAGE) =====================
    static class Bank {
        private final Map<String, Account> accounts = new HashMap<>();
        private final SecureRandom random = new SecureRandom();

        Account signUp(String name, String pin, String confirmPin) {
            name = name.trim();
            if (!name.matches("[\\p{L}][\\p{L} .'-]{1,49}"))
                throw new IllegalArgumentException(
                        "Enter a valid name (2-50 characters, letters only).");
            if (!pin.matches("[0-9]{4}"))
                throw new IllegalArgumentException("PIN must be exactly 4 digits.");
            if (!pin.equals(confirmPin))
                throw new IllegalArgumentException("PINs do not match.");

            String number;
            do {
                number = String.valueOf(1_000_000_000L + (long) (random.nextDouble() * 9_000_000_000L));
            } while (accounts.containsKey(number));

            byte[] salt = new byte[16];
            random.nextBytes(salt);
            Account account = new Account(number, name, pin, salt);
            accounts.put(number, account);
            return account;
        }

        Account find(String number) { return accounts.get(number.trim()); }

        static BigDecimal parseAmount(String text) {
            String s = text.trim();
            if (s.isEmpty())
                throw new IllegalArgumentException("Please enter an amount.");
            // digits only, optional 2 decimal places, max 9 whole digits
            if (!s.matches("[0-9]{1,9}(\\.[0-9]{1,2})?"))
                throw new IllegalArgumentException(
                        "Invalid amount. Use numbers only, up to 2 decimals (e.g. 500 or 250.75).");
            BigDecimal amount = new BigDecimal(s);
            if (amount.signum() <= 0)
                throw new IllegalArgumentException("Amount must be greater than 0.");
            return amount;
        }
    }

    // ===================== GUI =====================
    private static final Color PRIMARY = new Color(25, 80, 150);

    private final Bank bank = new Bank();
    private Account current;

    private final CardLayout cards = new CardLayout();
    private final JPanel root = new JPanel(cards);

    private final JTextField loginNumber = new JTextField();
    private final JPasswordField loginPin = new JPasswordField();
    private final JTextField signName = new JTextField();
    private final JPasswordField signPin = new JPasswordField();
    private final JPasswordField signConfirm = new JPasswordField();

    private final JLabel welcomeLabel = new JLabel("", SwingConstants.CENTER);
    private final JLabel numberLabel = new JLabel("", SwingConstants.CENTER);
    private final JLabel balanceLabel = new JLabel("", SwingConstants.CENTER);

    public DaltansBanking() {
        super("Java Banking System");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        root.add(buildLogin(), "login");
        root.add(buildSignUp(), "signup");
        root.add(buildDashboard(), "dashboard");
        add(root);
        setSize(430, 500);
        setLocationRelativeTo(null);
        setResizable(false);
    }

    private JPanel buildLogin() {
        JPanel p = page();
        p.add(title("Bank Login"));
        addField(p, "Account Number:", loginNumber);
        addField(p, "4-digit PIN:", loginPin);
        JButton login = button("Log In", this::handleLogin);
        loginPin.addActionListener(e -> handleLogin());
        p.add(login);
        p.add(button("Create New Account (Sign Up)", () -> show("signup")));
        return p;
    }

    private JPanel buildSignUp() {
        JPanel p = page();
        p.add(title("Sign Up"));
        addField(p, "Full Name:", signName);
        addField(p, "Create 4-digit PIN:", signPin);
        addField(p, "Confirm PIN:", signConfirm);
        p.add(button("Generate Account", this::handleSignUp));
        p.add(button("Back to Login", () -> show("login")));
        return p;
    }

    private JPanel buildDashboard() {
        JPanel p = page();
        welcomeLabel.setFont(new Font("SansSerif", Font.BOLD, 20));
        balanceLabel.setFont(new Font("SansSerif", Font.BOLD, 26));
        balanceLabel.setForeground(PRIMARY);
        p.add(welcomeLabel);
        p.add(numberLabel);
        p.add(balanceLabel);
        p.add(button("Cash In / Deposit Funds", this::handleDeposit));
        p.add(button("Cash Out / Withdraw", this::handleWithdraw));
        p.add(button("Check Balance", this::handleBalanceCheck));
        p.add(button("Log Out", () -> { current = null; show("login"); }));
        return p;
    }

    // ===================== ACTIONS =====================
    private void handleSignUp() {
        try {
            Account a = bank.signUp(signName.getText(),
                    new String(signPin.getPassword()),
                    new String(signConfirm.getPassword()));
            JTextField generated = new JTextField(a.number);
            generated.setEditable(false);
            JOptionPane.showMessageDialog(this, new Object[]{
                    "Account created! Starting balance: " + money(BigDecimal.ZERO),
                    "Save your account number (you need it to log in):", generated},
                    "Account Generated", JOptionPane.INFORMATION_MESSAGE);
            signName.setText("");
            signPin.setText("");
            signConfirm.setText("");
            show("login");
            loginNumber.setText(a.number);
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleLogin() {
        Account a = bank.find(loginNumber.getText());
        String pin = new String(loginPin.getPassword());
        loginPin.setText("");
        if (a == null) {
            error("Account not found.");
            return;
        }
        if (!checkPin(a, pin)) return;
        current = a;
        welcomeLabel.setText("Welcome, " + a.name);
        numberLabel.setText("Account No: " + a.number);
        hideBalance();
        show("dashboard");
    }

    private void handleDeposit() {
        String input = JOptionPane.showInputDialog(this, "Enter amount to deposit:",
                "Cash In", JOptionPane.QUESTION_MESSAGE);
        if (input == null) return;                       // user cancelled
        try {
            BigDecimal amount = Bank.parseAmount(input);
            if (!confirmWithPin("Deposit " + money(amount))) return;
            current.deposit(amount);
            showBalance();                               // instant update
            info("Deposit successful!\nNew balance: " + money(current.getBalance()));
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleWithdraw() {
        if (current.getBalance().signum() == 0) {
            error("Your balance is 0. Please deposit first.");
            return;
        }
        String input = JOptionPane.showInputDialog(this, "Enter amount to withdraw:",
                "Cash Out", JOptionPane.QUESTION_MESSAGE);
        if (input == null) return;
        try {
            BigDecimal amount = Bank.parseAmount(input);
            if (amount.compareTo(current.getBalance()) > 0) {
                error("Insufficient balance.");
                return;
            }
            if (!confirmWithPin("Withdraw " + money(amount))) return;
            current.withdraw(amount);
            showBalance();
            info("Withdrawal successful!\nRemaining balance: " + money(current.getBalance()));
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleBalanceCheck() {
        if (!confirmWithPin("View balance")) return;
        showBalance();
        info("Your current balance is " + money(current.getBalance()));
    }

    // ===================== SECURITY =====================
    private boolean confirmWithPin(String action) {
        JPasswordField field = new JPasswordField();
        field.addAncestorListener(new javax.swing.event.AncestorListener() {
            @Override
            public void ancestorAdded(javax.swing.event.AncestorEvent e) {
                SwingUtilities.invokeLater(field::requestFocusInWindow);
            }
            @Override
            public void ancestorRemoved(javax.swing.event.AncestorEvent e) { }
            @Override
            public void ancestorMoved(javax.swing.event.AncestorEvent e) { }
        });
        int choice = JOptionPane.showConfirmDialog(this,
                new Object[]{"Confirm: " + action, "Enter your PIN:", field},
                "Security Confirmation", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) return false;

        boolean ok = checkPin(current, new String(field.getPassword()));
        if (!ok && current.isLocked()) {                 // force log out
            current = null;
            show("login");
        }
        return ok;
    }

    private boolean checkPin(Account a, String pin) {
        if (a.verifyPin(pin)) return true;
        error(a.isLocked()
                ? "Account locked after 3 wrong PIN attempts."
                : "Incorrect PIN. Attempts left: " + a.attemptsLeft());
        return false;
    }

    // ===================== HELPERS =====================
    private void showBalance() { balanceLabel.setText(money(current.getBalance())); }

    private void hideBalance() { balanceLabel.setText("Balance: ******"); }

    private static String money(BigDecimal v) {
        return "PHP " + new DecimalFormat("#,##0.00").format(v);
    }

    private void show(String name) { cards.show(root, name); }

    private void error(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Error", JOptionPane.ERROR_MESSAGE);
    }

    private void info(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Success", JOptionPane.INFORMATION_MESSAGE);
    }

    private static JPanel page() {
        JPanel p = new JPanel(new GridLayout(0, 1, 0, 8));
        p.setBorder(new EmptyBorder(25, 45, 25, 45));
        return p;
    }

    private static JLabel title(String text) {
        JLabel l = new JLabel(text, SwingConstants.CENTER);
        l.setFont(new Font("SansSerif", Font.BOLD, 24));
        l.setForeground(PRIMARY);
        return l;
    }

    private static void addField(JPanel p, String label, JTextField field) {
        p.add(new JLabel(label));
        p.add(field);
    }

    private static JButton button(String text, Runnable action) {
        JButton b = new JButton(text);
        b.setBackground(PRIMARY);
        b.setForeground(Color.WHITE);
        b.setOpaque(true);
        b.setBorderPainted(false);
        b.setFocusPainted(false);
        b.addActionListener(e -> action.run());
        return b;
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new DaltansBanking().setVisible(true));
    }
}