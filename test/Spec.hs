module Main (main) where

import Test.Hspec (hspec)

import qualified WebAuthn.ClientSpec

main :: IO ()
main = hspec WebAuthn.ClientSpec.spec
