package securelog;

/** Observer interface: anything that wants to be told about alerts implements this. */
public interface AlertListener {

    void onAlert(Alert alert);
}
