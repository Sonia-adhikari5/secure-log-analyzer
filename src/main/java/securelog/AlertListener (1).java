package securelog;

/** Prints each alert to standard output as soon as it is raised. */
public final class ConsoleAlertListener implements AlertListener {

    @Override
    public void onAlert(Alert alert) {
        System.out.println(alert);
    }
}
