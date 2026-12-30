package declaration

var called func(struct{})

// Call calls the function that the main package stores in the variable it shares with called.
func Call() { called(struct{}{}) }
