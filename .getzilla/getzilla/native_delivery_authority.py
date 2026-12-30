"""Core-owned operator authority port for the native Factory delivery consumer."""
import os
from pathlib import Path
import re
import sys

from .state import bind_session, current_session, has_valid_approval


_RESOURCES=frozenset({'mcp__github__native_branch_push','mcp__github__native_draft_create',
                      'mcp__github__native_ready','mcp__jira__native_review_request','mcp__jira__native_owner_merge_confirmation','mcp__jira__native_codex_review_receipt','mcp__github__native_merge','mcp__factory__native_continuation',
                      'mcp__github__native_release_tag','mcp__github__native_release_publish','mcp__factory__native_application_activate'})
_EXACT_RESOURCES=frozenset({'mcp__factory__native_continuation','mcp__github__native_release_tag',
                           'mcp__github__native_release_publish','mcp__factory__native_application_activate'})
_OPERATOR_CLI=Path(__file__).resolve().parents[2]/'scripts'/'getzilla_approve.py'


class NativeDeliveryAuthority:
    def __init__(self,runner):
        self.runner=runner

    def bind_session(self,session_id):
        bind_session(session_id)
        if current_session()!=session_id:
            raise ValueError('native_delivery_session_invalid')

    @staticmethod
    def _validate(root,policy_id,resource,key):
        if (not isinstance(root,Path) or not root.is_absolute() or resource not in _RESOURCES
                or not isinstance(key,str) or not re.fullmatch(r'[0-9a-f]{64}',key)
                or not isinstance(policy_id,str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}',policy_id)):
            raise ValueError('native_delivery_grant_invalid')

    def recheck(self,root,policy_id,resource,key):
        self._validate(root,policy_id,resource,key)
        return has_valid_approval(root,'external-write',action='external-write',resource=resource,
            reason='Native delivery exact operation '+key,policy_id=policy_id) is True

    def proof(self,root,policy_id,resource,key):
        """Return the digest of the actual valid persisted grant, never an operation key."""
        self._validate(root,policy_id,resource,key)
        value=has_valid_approval(root,'external-write',action='external-write',resource=resource,
            reason='Native delivery exact operation '+key,policy_id=policy_id,return_digest=True)
        if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}',value):
            raise ValueError('native_delivery_grant_proof_unavailable')
        return value

    def grant(self,root,policy_id,resource,key):
        self._validate(root,policy_id,resource,key)
        if (resource in {'mcp__jira__native_owner_merge_confirmation','mcp__jira__native_codex_review_receipt','mcp__github__native_merge','mcp__factory__native_continuation'}
                or resource in _EXACT_RESOURCES
                or not has_valid_approval(root,'external-write',action='external-write',resource=resource)):
            session=current_session()
            if not session:
                raise ValueError('native_delivery_session_invalid')
            # Keep grant authoring in the existing operator command (which owns
            # policy materialization and audit). Execute the installed source,
            # not a script selected from the model's candidate workspace.
            result=self.runner.run(argv=(sys.executable,'-I','-B',str(_OPERATOR_CLI),'external-write',
                '--reason','Native delivery exact operation '+key,'--ttl','1',
                '--action','external-write','--resource',resource,'--policy-id',policy_id),
                cwd=root,environment={'PATH':os.defpath,'HOME':str(Path.home()),'GETZILLA_SESSION_ID':session},
                stdin=b'',timeout_seconds=30,max_output_bytes=65_536)
            if result.returncode!=0:
                return False
        # A successful command is not itself authority: re-read exact custody.
        if resource in _EXACT_RESOURCES:
            return self.recheck(root,policy_id,resource,key)
        return has_valid_approval(root,'external-write',action='external-write',resource=resource) is True
