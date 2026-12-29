package intercept

// AssetDeletionTool is the platform tool that deletes assets from the library
// every task shares. A prompt-injected page can make an agent call it, so each
// call takes the built-in human approval ("[built-in] Asset deletion").
const AssetDeletionTool = "delete_assets_by_host"

// IsAssetDeletionTool reports whether name is AssetDeletionTool.
func IsAssetDeletionTool(name string) bool { return name == AssetDeletionTool }

// MatchAssetDeletion decides a call of AssetDeletionTool from the loaded rules,
// like the other built-in approvals: a deny wins, an allow rule and Turbo cannot
// skip it, and an unreadable rule store denies. No answer in time denies too,
// whatever the rule's timeout says.
func (i *Interceptor) MatchAssetDeletion(toolName string, input []byte) (Decision, bool) {
	if !IsAssetDeletionTool(toolName) {
		return Decision{}, false
	}
	d, ok := i.matchBuiltinHumanApproval(toolName, input)
	if ok && d.Action == "ask" {
		d.TimeoutAction = "deny"
	}
	return d, ok
}
