import VaultKeyCard from "../components/VaultKeyCard";
import Icon from "../components/Icon";

const SECURITY_FACTS = [
    {
        icon: "lock",
        title: "AES-256-GCM",
        text: "Every file is encrypted in this browser with a random key and a random IV."
    },
    {
        icon: "key",
        title: "PBKDF2-SHA256",
        text: "A password becomes a key with 310,000 rounds, and the salt is random for every file."
    },
    {
        icon: "shield",
        title: "RSA-OAEP 2048",
        text: "Your key pair lets you open hybrid (SFS2) files without typing a password."
    }
];

/**
 * "Security" page: the existing key pair card plus the facts that describe
 * what the code really does. Nothing here is a made-up score or statistic.
 */
function SecurityPage() {
    return (
        <>
            <section className="page-head">
                <h1>Security</h1>
                <p>
                    Your key pair is created in this browser. The server keeps your
                    public key and a copy of your private key that only your vault
                    password can open.
                </p>
            </section>

            <VaultKeyCard />

            <section className="panel">
                <div className="panel-heading">
                    <span className="step-badge">
                        <Icon name="shield" size={15} />
                    </span>
                    <div className="panel-heading-text">
                        <h2>How your files are protected</h2>
                        <p className="hint">
                            These are the algorithms this application uses for every
                            stored file.
                        </p>
                    </div>
                </div>

                <ul className="info-list">
                    {SECURITY_FACTS.map((fact) => (
                        <li key={fact.title} className="info-item">
                            <span className="info-icon">
                                <Icon name={fact.icon} size={16} />
                            </span>
                            <span className="info-text">
                                <strong>{fact.title}</strong>
                                <small>{fact.text}</small>
                            </span>
                        </li>
                    ))}
                </ul>
            </section>
        </>
    );
}

export default SecurityPage;
