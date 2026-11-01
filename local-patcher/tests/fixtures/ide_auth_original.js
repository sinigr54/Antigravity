// Synthetic fixture for a legacy IDE authentication layout, not Google source.
// The fixture is parsed in tests and must never be used as a real client module.
class AuthFlow {
    async signIn(t){if(this.actor.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),this.service.resetIsTierGCPTos(),this.flags.isGoogleInternal){try{await this.service.loadCodeAssist(t);const{settings:s,userTier:u}=await this.refreshUserStatus(t),i=identity(t);this.status.pushUpdate(i),this.actor.send({type:"AUTH_SUCCESS",tokenInfo:t}),this.events.fire({settings:s,userTier:u})}catch(e){this.failed(e)}return}this.regionCheck(t)}
}
