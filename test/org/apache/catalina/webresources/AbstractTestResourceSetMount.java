/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.webresources;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.util.Set;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.WebResource;

public abstract class AbstractTestResourceSetMount
        extends AbstractTestResourceSet {

    @Override
    public final String getMount() {
        return "/mount";
    }

    @Override
    public final String getMountPath() {
        return "/mount";
    }

    @Test
    public final void testGetResourceAbove() {
        WebResource webResource = resourceRoot.getResource("/");
        Assert.assertFalse(webResource.exists());
    }

    @Test
    public final void testListAbove() {
        String[] results = resourceRoot.list("/");

        Assert.assertNotNull(results);
        Assert.assertEquals(1, results.length);
        Assert.assertEquals(getMount().substring(1), results[0]);
    }

    @Test
    public final void testListWebAppPathsAbove() {
        Set<String> results = resourceRoot.listWebAppPaths("/");

        Assert.assertNotNull(results);
        Assert.assertEquals(1, results.size());
        Assert.assertTrue(results.contains(getMount() + "/"));
    }

    @Test
    public void testMkdirAbove() {
        Assert.assertFalse(resourceRoot.mkdir("/"));
    }

    @Test
    public void testWriteAbove() {
        InputStream is = new ByteArrayInputStream("test".getBytes());
        Assert.assertFalse(resourceRoot.write("/", is, false));
    }

    /*
     * The following tests check that a path that only shares a prefix with the
     * web application mount point - i.e. the mount point is not followed by a
     * path separator - is not treated as if it was located within the mount
     * point. Without the mount point boundary check, a request for
     * "/mountd1/..." is mapped to "d1/..." within this resource set, which
     * bypasses any security constraints defined for the mount point.
     */

    @Test
    public final void testGetResourceOutsideMountNoSeparator() {
        String path = getMount() + "d1";
        WebResource webResource = resourceRoot.getResource(path);

        Assert.assertFalse(webResource.exists());
        Assert.assertFalse(webResource.isDirectory());
        Assert.assertEquals(path, webResource.getWebappPath());
    }

    @Test
    public final void testGetResourceFileOutsideMountNoSeparator() {
        String path = getMount() + "d1/d1-f1.txt";
        WebResource webResource = resourceRoot.getResource(path);

        Assert.assertFalse(webResource.exists());
        Assert.assertFalse(webResource.isFile());
        Assert.assertNull(webResource.getInputStream());
    }

    @Test
    public final void testListOutsideMountNoSeparator() {
        String[] results = resourceRoot.list(getMount() + "d1");

        Assert.assertNotNull(results);
        Assert.assertEquals(0, results.length);
    }

    @Test
    public final void testListWebAppPathsOutsideMountNoSeparator() {
        Set<String> results = resourceRoot.listWebAppPaths(getMount() + "d1");

        // StandardRoot returns null rather than an empty Set
        Assert.assertNull(results);
    }

    @Test
    public final void testListWebAppPathsOutsideMountNoSeparatorTrailingSlash() {
        Set<String> results = resourceRoot.listWebAppPaths(getMount() + "d1/");

        // StandardRoot returns null rather than an empty Set
        Assert.assertNull(results);
    }

    @Test
    public final void testMkdirOutsideMountNoSeparator() {
        String newDirName = getNewDirName();
        File file = new File(getBaseDir(), newDirName);

        Assert.assertFalse(file.exists());
        try {
            Assert.assertFalse(resourceRoot.mkdir(getMount() + newDirName));
            // Nothing must have been created outside of the mount point
            Assert.assertFalse(file.exists());
        } finally {
            // Clean up if the assertions above failed
            file.delete();
        }
    }

    @Test
    public final void testWriteOutsideMountNoSeparator() {
        String newFileName = getNewFileName();
        File file = new File(getBaseDir(), newFileName);
        InputStream is = new ByteArrayInputStream("test".getBytes());

        Assert.assertFalse(file.exists());
        try {
            Assert.assertFalse(resourceRoot.write(getMount() + newFileName, is, false));
            // Nothing must have been written outside of the mount point
            Assert.assertFalse(file.exists());
        } finally {
            // Clean up if the assertions above failed
            file.delete();
        }
    }

    @Override
    public void testNoArgConstructor() {
        // NO-OP
    }
}
