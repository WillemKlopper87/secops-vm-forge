-- Forge schema v8: patch currency in the fleet view and CVE evidence per image.
-- The image each VM was built from (empty for requests made before v8), so
-- the portal can show its age and whether a newer image exists.
ALTER TABLE requests ADD COLUMN image_ref text NOT NULL DEFAULT '';

-- Whether the VM's last weekly report said a reboot is needed to finish
-- applying updates (NULL: the agent did not say), and since which scan.
ALTER TABLE host_compliance
    ADD COLUMN reboot_required       boolean,
    ADD COLUMN reboot_required_since timestamptz;

-- CVE gate evidence per image (forge-imagereg register): the SBOM digest and
-- blocking-severity findings accepted by an exception or with no fix yet.
ALTER TABLE images
    ADD COLUMN sbom_sha256  text    NOT NULL DEFAULT '',
    ADD COLUMN cve_excepted integer NOT NULL DEFAULT 0,
    ADD COLUMN cve_unfixed  integer NOT NULL DEFAULT 0;
