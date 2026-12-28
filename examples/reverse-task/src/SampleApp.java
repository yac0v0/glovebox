// Own audit sample for jadx/apktool style analysis.
public class SampleApp {
    static final String EXPECTED = "GB-SAMPLE-2026";
    static boolean checkLicense(String input) { return EXPECTED.equals(input); }
    public static void main(String[] args) {
        System.out.println(args.length > 0 && checkLicense(args[0]) ? "ok" : "denied");
    }
}
