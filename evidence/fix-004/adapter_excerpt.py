class LocalAdapter:
    def __init__(self, prepared, coordinator, bundle, bundle_sha, package_root, package_sha):
        # A must separately bind actual reviewed evidence and Owner session.
        # A local file/hash is not a signature or actual authority by itself.
        c.require(type(bundle) is dict and set(bundle)=={'session','inputs','owner','qualification','legacy'}
                  and c.digest(bundle)==bundle_sha, 'exact approved private bundle required')
        self.prepared=prepared; self.coordinator=coordinator; self.bundle=bundle
        self.session=bundle['session']; self.inputs=bundle['inputs']; self.package_root=package_root; self.package_sha=package_sha
        c.require(coordinator==prepared/'rev15-control', 'one fixed coordinator for prepared resource domain')
        c.require(self.inputs['prepared_root']==str(prepared) and self.inputs['package_sha256']==package_sha, 'package/root mismatch')
        c.require(c.digest(self.inputs)==self.session['inputs_sha256'], 'input envelope mismatch')
        owner=bundle['owner']; qualification=bundle['qualification']; legacy=bundle['legacy']
        c.require(c.digest(owner)==self.session['owner_decision_sha256'] and c.digest(qualification)==self.session['qualification_sha256'], 'authority evidence mismatch')
        c.require(owner.get('decision')=='APPROVED_LOCAL_DEV_REPEATABLE_SESSION' and owner.get('risk_accepted') is True
                  and owner.get('inputs_sha256')==self.session['inputs_sha256'] and owner.get('host_sha256')==self.session['host_sha256']
                  and owner.get('expires_epoch')==self.session['expires_epoch'] and owner.get('qualification_sha256')==self.session['qualification_sha256']
                  and type(owner.get('approval_ref')) is str and owner['approval_ref'].startswith('https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#issuecomment-'), 'actual separately approved session record required')
        c.require(qualification.get('design')==c.DESIGN and qualification.get('head')==c.HEAD and qualification.get('tree')==c.TREE
                  and qualification.get('package_sha256')==package_sha and qualification.get('inputs_sha256')==self.session['inputs_sha256']
                  and all(type(qualification.get(k)) is str and qualification[k].startswith('https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#pullrequestreview-') for k in ('standards','spec'))
                  and qualification['standards']!=qualification['spec'], 'actual consolidated qualification record required')
        c.require(c.digest(legacy)==self.inputs['legacy_sha256'] and legacy.get('disposition') in ('VERIFIED_PRE_NATIVE_NO_INIT','KNOWN_TERMINAL_COMPATIBLE')
                  and type(legacy.get('evidence_refs')) is list and bool(legacy['evidence_refs']) and type(legacy.get('initial_outputs')) is dict,
                  'legacy effects unresolved')
        self.note=None; self.paths=None; self.control=None; self.package_check=None

    def check_immutable(self):
        if self.package_check is not None:
            self.package_check()
        c.require(c.digest(host_identity())==self.session['host_sha256'], 'host drift')
        c.valid_session(self.session,self.coordinator,int(time.time()))
        check_environment(self.inputs['path_env'])
        minimum=self.inputs['minimum_free_bytes']
        c.require(type(minimum) is int and minimum>=1024**3 and shutil.disk_usage(self.prepared).free>=minimum, 'insufficient disk')
        c.require(legacy_inventory(self.prepared)==self.bundle['legacy']['inventory'], 'legacy metadata drift')
        source_hash=verify_source(self.prepared/'source')
        c.require(source_hash==self.inputs['source_manifest_sha256'], 'source manifest identity mismatch')
        self.paths=verify_pins(self.inputs,self.prepared)
        c.require(hash_file(self.prepared/'private/mvp-exec-tools.json')==self.inputs['tools_sha256'], 'tool config drift')
        c.require(hash_file(self.prepared/'workspace/py-direct/expected-venv.json')==self.inputs['expected_venv_sha256'], 'venv expectation drift')
