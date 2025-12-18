#!/bin/bash

echo "=========================================="
echo "    IN-TOTO Supply Chain Demo"
echo "=========================================="
echo ""

# Clean previous run
echo "🧹 Cleaning previous artifacts..."
rm -rf artifacts/* metadata/*
echo ""

echo "🔧 Step 1: Running Supply Chain (main.go)"
echo "This will:"
echo "  - Create a signed layout defining the supply chain"
echo "  - Execute build step (compile hello.go)"
echo "  - Execute test step (run tests)"
echo "  - Execute package step (create tar archive)"
echo "  - Sign each step with respective keys"
echo ""

go run main.go

echo ""
echo "🔍 Step 2: Verifying Supply Chain (verifier.go)"
echo "This will:"
echo "  - Verify the layout signature"
echo "  - Verify all step signatures"
echo "  - Check artifact integrity"
echo ""

go run src/verifier.go

echo ""
echo "🎯 Demo completed successfully!"
echo "Files generated:"
echo "  - metadata/root.layout (signed layout)"
echo "  - metadata/*.link (signed step metadata)"
echo "  - artifacts/hello (compiled binary)"
echo "  - artifacts/package.tar (final package)"
echo ""