package to.schauer.schautrack

import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Round-2 finding 24: the API token and session cookie (schautrack_prefs) never
 * leave the device. Targeting API 31+, allowBackup="false" does not stop a
 * device-to-device transfer; only dataExtractionRules does.
 */
class NoBackupTest {
    private fun doc(path: String) = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        .newDocumentBuilder().parse(File(path))

    @Test
    fun `the manifest points at rules that exclude shared preferences from backup and transfer`() {
        val app = doc("src/main/AndroidManifest.xml").getElementsByTagName("application").item(0) as Element
        val ns = "http://schemas.android.com/apk/res/android"
        assertTrue(app.getAttributeNS(ns, "allowBackup") == "false")
        val rules = app.getAttributeNS(ns, "dataExtractionRules")
        assertTrue("dataExtractionRules is set: '$rules'", rules == "@xml/data_extraction_rules")
        val xml = doc("src/main/res/xml/data_extraction_rules.xml")
        for (section in listOf("cloud-backup", "device-transfer")) {
            val el = xml.getElementsByTagName(section).item(0) as? Element
            assertTrue("$section is declared", el != null)
            val excludes = el!!.getElementsByTagName("exclude")
            val domains = (0 until excludes.length).map { (excludes.item(it) as Element).getAttribute("domain") }
            assertTrue("$section excludes sharedpref: $domains", "sharedpref" in domains)
            assertTrue("$section excludes everything else too: $domains", domains.containsAll(listOf("root", "file", "database", "external")))
        }
    }
}
