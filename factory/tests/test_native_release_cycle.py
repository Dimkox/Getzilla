from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock
from hashlib import sha256

from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent, ReleaseTagObservation
from getzilla_factory.native_release_cycle import NativeReleaseCycle


class NativeReleaseCycleTests(TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.raw=b'exact artifact'
        self.intent=ReleaseIntent('9.9.9','a'*40,'b'*40,'getzilla-v9.9.9.zip',sha256(self.raw).hexdigest(),len(self.raw))
        self.path=Path(temp.name)/self.intent.artifact_name
        self.path.write_bytes(self.raw)
        self.path.chmod(0o400)
        self.journal=Mock()
        self.journal.reservation_state.return_value='absent'
        self.journal.observe_tag.return_value=ReleaseTagObservation('Dimkox/Getzilla',self.intent.tag,'a'*40,'a'*40,'b'*40)
        self.journal.complete_bytes.return_value=('observed',self.raw)
        self.writer=Mock()
        self.writer.preflight_tag.side_effect=lambda value:nullcontext(lambda:self.writer.tag(value))
        self.writer.preflight_release.side_effect=lambda value,path:nullcontext(lambda:self.writer.release(value,path))
        self.readback=Mock(return_value=self.raw)
        self.cycle=NativeReleaseCycle(self.journal,self.writer,self.readback)

    def test_reserved_effects_then_independent_bytes(self):
        self.journal.reserve.side_effect=['reserved','reserved']
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_observed',self.raw))
        self.writer.tag.assert_called_once_with(self.intent)
        self.writer.release.assert_called_once_with(self.intent,self.path)
        self.journal.complete_bytes.assert_called_once_with(self.intent,self.readback)

    def test_uncertain_reply_reconciles_without_redispatch(self):
        self.journal.reservation_state.side_effect=['absent','absent','unknown','unknown']
        self.journal.reserve.side_effect=['reserved','reserved']
        self.writer.release.side_effect=DeliveryError('transport timeout')
        self.journal.complete_bytes.side_effect=[('unknown',None),('observed',self.raw)]
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_waiting_readback',None))
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_observed',self.raw))
        self.writer.tag.assert_called_once()
        self.writer.release.assert_called_once()
        self.writer.preflight_tag.assert_called_once()
        self.writer.preflight_release.assert_called_once()

    def test_transient_preflight_does_not_reserve_and_next_tick_dispatches_once(self):
        self.writer.preflight_tag.side_effect=[DeliveryError('GET timeout'),nullcontext(lambda:self.writer.tag(self.intent))]
        self.journal.reserve.side_effect=['reserved','reserved']
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_waiting_tag_preflight',None))
        self.journal.reserve.assert_not_called()
        self.writer.tag.assert_not_called()
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_observed',self.raw))
        self.writer.tag.assert_called_once_with(self.intent)
        self.writer.release.assert_called_once_with(self.intent,self.path)

    def test_release_preflight_failure_does_not_burn_release_reservation(self):
        self.writer.preflight_release.side_effect=[DeliveryError('provider read unavailable'),
            nullcontext(lambda:self.writer.release(self.intent,self.path))]
        self.journal.reservation_state.side_effect=['absent','absent','unknown','absent']
        self.journal.reserve.side_effect=['reserved','reserved']
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_waiting_release_preflight',None))
        self.journal.reserve.assert_called_once_with(self.intent,'tag')
        self.writer.release.assert_not_called()
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_observed',self.raw))
        self.writer.tag.assert_called_once()
        self.writer.release.assert_called_once()

    def test_tag_readback_failure_prevents_release(self):
        self.journal.reserve.side_effect=['reserved']
        self.journal.observe_tag.side_effect=ReleaseDispatchError('release_readback_unavailable')
        self.assertEqual(self.cycle.advance(self.intent,self.path),('release_waiting_tag',None))
        self.writer.release.assert_not_called()

    def test_mismatched_download_never_returns_artifact(self):
        self.journal.reservation_state.side_effect=['unknown','unknown']
        self.journal.complete_bytes.side_effect=ReleaseDispatchError('release_asset_bytes_mismatch')
        with self.assertRaisesRegex(ReleaseDispatchError,'release_asset_bytes_mismatch'):
            self.cycle.advance(self.intent,self.path)

    def test_mismatched_local_package_never_reserves(self):
        self.path.chmod(0o600)
        self.path.write_bytes(b'wrong')
        with self.assertRaises(ReleaseDispatchError):
            self.cycle.advance(self.intent,self.path)
        self.journal.reserve.assert_not_called()

    def test_writer_refuses_old_version_and_never_overwrites(self):
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},
            {'ref':'refs/tags/'+self.intent.tag,'object':{'type':'commit','sha':'c'*40}}]
        writer=GhReleaseWriter(transport,lambda *_:True)
        with self.assertRaisesRegex(ReleaseDispatchError,'release_version_already_exists'):
            writer.tag(self.intent)
        self.assertTrue(all(call.args[0]=='GET' for call in transport._run.call_args_list))

    def test_writer_creates_only_exact_ref(self):
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},None,None,{}]
        GhReleaseWriter(transport,lambda *_:True).tag(self.intent)
        self.assertEqual(transport._run.call_args.args,('POST','repos/Dimkox/Getzilla/git/refs'))
        self.assertEqual(transport._run.call_args.kwargs,{'payload':{'ref':'refs/tags/'+self.intent.tag,'sha':self.intent.source_commit}})

    def test_writer_release_never_sets_latest_or_overwrites(self):
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport.gh_path=Path('/usr/bin/gh')
        transport.runner=Mock()
        transport.runner.run.return_value=Mock(returncode=0)
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},
            {'ref':'refs/tags/'+self.intent.tag,'object':{'type':'commit','sha':self.intent.source_commit}},None]
        GhReleaseWriter(transport,lambda *_:True).release(self.intent,self.path)
        argv=transport.runner.run.call_args.kwargs['argv']
        self.assertIn('--latest=false',argv)
        self.assertIn('--verify-tag',argv)
        self.assertNotIn('--clobber',argv)
        self.assertEqual(argv[:4],('/usr/bin/gh','release','create',self.intent.tag))
        self.assertNotEqual(argv[4],str(self.path))
        self.assertEqual(Path(argv[4]).name,self.intent.artifact_name)

    def test_asset_download_uses_independent_exact_observer(self):
        from getzilla_factory.native_release_cycle import GhReleaseAssetReader
        from getzilla_factory.github_release_observer import GhReleaseObserver
        from getzilla_factory.github_delivery_transport import GhDraftTransport
        transport=Mock(spec=GhDraftTransport,repository_id='Dimkox/Getzilla')
        transport.gh_path=Path('/usr/bin/gh')
        transport.runner=Mock()
        observer=Mock(spec=GhReleaseObserver,transport=transport)
        receipt={'asset_id':1,'release_id':2,**self.intent.request()}
        observer.observe_release.return_value=receipt
        def download(**kwargs):
            args=kwargs['argv']
            self.assertEqual(args[:4],('/usr/bin/gh','release','download',self.intent.tag))
            self.assertIn(self.intent.artifact_name,args)
            self.assertNotIn('--clobber',args)
            folder=Path(args[args.index('--dir')+1])
            (folder/self.intent.artifact_name).write_bytes(self.raw)
            return Mock(returncode=0)
        transport.runner.run.side_effect=download
        self.assertEqual(GhReleaseAssetReader(observer,transport.runner)(self.intent,receipt),self.raw)
        self.assertEqual(observer.observe_release.call_count,2)

    def test_writer_refuses_revoked_stage_after_preflight(self):
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},None,None]
        grant=Mock(return_value=False)
        with self.assertRaisesRegex(ReleaseDispatchError,'release_authority_refused'):
            GhReleaseWriter(transport,grant).tag(self.intent)
        grant.assert_called_once_with(self.intent,'tag')
        self.assertTrue(all(call.args[0]=='GET' for call in transport._run.call_args_list))

    def test_writer_uploads_private_verified_copy_not_mutable_input_path(self):
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport.gh_path=Path('/usr/bin/gh')
        transport.runner=Mock()
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},
            {'ref':'refs/tags/'+self.intent.tag,'object':{'type':'commit','sha':self.intent.source_commit}},None]
        def grant(*_):
            self.path.chmod(0o600)
            self.path.write_bytes(b'changed original')
            return True
        def run(**kwargs):
            upload=Path(kwargs['argv'][4])
            self.assertNotEqual(upload,self.path)
            self.assertEqual(upload.read_bytes(),self.raw)
            return Mock(returncode=0)
        transport.runner.run.side_effect=run
        GhReleaseWriter(transport,grant).release(self.intent,self.path)

    def test_release_preflight_stages_private_bytes_and_dispatch_is_one_shot(self):
        from unittest.mock import patch
        from getzilla_factory.native_release_cycle import GhReleaseWriter,verify_package
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport.gh_path=Path('/usr/bin/gh')
        transport.runner=Mock()
        transport.runner.run.return_value=Mock(returncode=0)
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},
            {'ref':'refs/tags/'+self.intent.tag,'object':{'type':'commit','sha':self.intent.source_commit}},None]
        grant=Mock(return_value=True)
        writer=GhReleaseWriter(transport,grant)
        with patch('getzilla_factory.native_release_cycle.verify_package',wraps=verify_package) as verified:
            with writer.preflight_release(self.intent,self.path) as dispatch:
                staged=verified.call_args.args[1]
                self.assertNotEqual(staged,self.path)
                self.assertEqual(staged.read_bytes(),self.raw)
                self.assertTrue(all(call.args[0]=='GET' for call in transport._run.call_args_list))
                grant.assert_not_called()
                transport.runner.run.assert_not_called()
                dispatch()
                with self.assertRaisesRegex(ReleaseDispatchError,'release_dispatch_reused'):
                    dispatch()
        self.assertFalse(staged.exists())
        grant.assert_called_once_with(self.intent,'release')
        transport.runner.run.assert_called_once()

    def test_release_preflight_refuses_untrusted_temp_parent(self):
        from unittest.mock import patch
        from getzilla_factory.native_release_cycle import GhReleaseWriter
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        transport=Mock(spec=GhBranchTransport,repository_id='Dimkox/Getzilla',base_ref='l5/linux-only-20261225')
        transport.gh_path=Path('/usr/bin/gh')
        transport._run.side_effect=[
            {'ref':'refs/heads/l5/linux-only-20261225','object':{'type':'commit','sha':self.intent.source_commit}},
            {'sha':self.intent.source_commit,'tree':{'sha':self.intent.source_tree}},
            {'ref':'refs/tags/'+self.intent.tag,'object':{'type':'commit','sha':self.intent.source_commit}},None]
        unsafe=self.path.parent/'unsafe-temp'
        unsafe.mkdir(mode=0o700)
        unsafe.chmod(0o777)
        grant=Mock(return_value=True)
        with patch('tempfile.gettempdir',return_value=str(unsafe)):
            with self.assertRaisesRegex(ReleaseDispatchError,'release_stage_custody_invalid'):
                with GhReleaseWriter(transport,grant).preflight_release(self.intent,self.path):
                    pass
        grant.assert_not_called()
        self.assertTrue(all(call.args[0]=='GET' for call in transport._run.call_args_list))
