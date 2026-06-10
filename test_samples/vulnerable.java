import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.DocumentBuilder;
import org.w3c.dom.Document;
import java.io.File;

public class XmlParser {

    // SEC-012: Twilio API Key
    private static final String TWILIO_KEY = "SK1234567890abcdef1234567890abcdef";

    // SEC-013: SendGrid API Key
    private static final String SENDGRID_KEY = "SG.ABCDEFGHIJKLMNOPQRSTUV.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRS";

    public void parseXml(String filePath) throws Exception {
        // VLN-020: Potential XXE Vulnerability
        // DocumentBuilderFactory is instantiated without disabling external entities.
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document document = builder.parse(new File(filePath));
        
        System.out.println("Root element: " + document.getDocumentElement().getNodeName());
    }
}
